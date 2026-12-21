"""Exercise the runtime SQL path with scripted, DDL-free synthetic connections."""

import json
import re
from hashlib import sha256
from unittest import TestCase
from unittest.mock import patch
from uuid import UUID

from craft_app import __main__ as app
from craft_app.service import Rights
from craft_app.sql_search import _BINARY_COLUMNS, _METADATA_COLUMNS, _PASSAGE_COLUMNS
from craft_app.store import Store


_CATALOG = "abcf0000-0000-0000-0000-000000000001"
_AUTHORITY = "abcf0000-0000-0000-0000-000000000002"


class SqlSession:
    def __init__(self, checks):
        self.checks = iter(checks)
        self.closed = self.rolled_back = False

    def autocommit(self, value):
        pass

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *error):
        pass

    def execute(self, statement, params=()):
        part, self.rows = next(self.checks)
        if part not in statement:
            raise AssertionError(f"Unexpected synthetic SQL step, expected {part!r}")
        if re.search(r"\b(?:CREATE|DROP|ALTER|TRUNCATE)\s+(?:FULLTEXT|SCHEMA|TABLE\s+dbo\.)",
                     statement, re.I):
            raise AssertionError("Permanent SQL DDL in runtime")
        if callable(self.rows):
            self.rows = self.rows(params)

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchmany(self, size):
        return self.rows[:size]

    def fetchall(self):
        return self.rows

    def commit(self):
        pass

    def rollback(self):
        self.rolled_back = True

    def close(self):
        self.closed = True


def _opening(name, identity, *, catalog, state=(1, 1, 5, 5, 1)):
    tables = dict(_METADATA_COLUMNS)
    if catalog:
        tables["craft_passages"] = _PASSAGE_COLUMNS
    columns = [
        (table, column, data_type, column == "id",
         "Latin1_General_100_BIN2" if column in _BINARY_COLUMNS else None)
        for table, shape in tables.items() for column, data_type in shape.items()
    ]
    keys = [("craft_metadata", "singleton"), ("craft_search_state", "singleton")]
    if catalog:
        keys += [("craft_passages", "id"), ("craft_passages", "anchor")]
    return [("SELECT DB_NAME()", [(name, identity.upper())]), ("FROM sys.columns", columns),
            ("FROM sys.indexes", keys), ("ISJSON", [] if state is None else [state]),
            ("HAS_PERMS_BY_NAME", [(1,) if catalog else (1, 1)])]


class RuntimeStoreTests(TestCase):
    def test_open_needs_no_setup_or_write(self):
        for role, name, identity in (("catalog", "Catalog", _CATALOG),
                                     ("authority", "Authority", _AUTHORITY)):
            with self.subTest(role=role):
                trace = _opening(name, identity, catalog=role == "catalog",
                                 state=(1, 1, 5, 5 if role == "catalog" else 0, 1))
                connection = SqlSession(trace)
                store = Store.open(lambda: connection, database=name, store_id=identity, role=role)
                self.assertEqual(store._identity, identity)
                self.assertTrue(connection.closed)
                self.assertIsNone(next(connection.checks, None))

    def test_mismatch_and_incomplete_installations_fail_closed(self):
        good = _opening("Catalog", _CATALOG, catalog=True)
        invalid = (
            ([("SELECT DB_NAME()", [])], PermissionError),
            ([("SELECT DB_NAME()", [("Other", _CATALOG)])], PermissionError),
            ([("SELECT DB_NAME()", [("Catalog", _AUTHORITY)])], PermissionError),
            (good[:1] + [("FROM sys.columns", [])], RuntimeError),
            (good[:2] + [("FROM sys.indexes", [])], RuntimeError),
            (_opening("Catalog", _CATALOG, catalog=True, state=None), RuntimeError),
            (_opening("Catalog", _CATALOG, catalog=True, state=(1, 1, 5, 4, 1)), RuntimeError),
            (_opening("Catalog", _CATALOG, catalog=True, state=(1, 1, 5, 5, 0)), RuntimeError),
            (good[:-1] + [("HAS_PERMS_BY_NAME", [(0,)])], PermissionError),
        )
        for trace, error in invalid:
            with self.subTest(trace=trace[-1][0], error=error):
                connection = SqlSession(trace)
                with self.assertRaises(error):
                    Store.open(lambda: connection, database="Catalog", store_id=_CATALOG, role="catalog")
                self.assertTrue(connection.rolled_back and connection.closed)
        for store_id in ("", "unknown", str(UUID(int=0)), None):
            with self.subTest(store_id=store_id), self.assertRaises(ValueError):
                Store.open(self.fail, database="Catalog", store_id=store_id, role="catalog")

    def test_configured_entry_point_opens_both_expected_stores(self):
        settings = {"CRAFT_TOKEN": "sample-token", "CRAFT_DB": "Catalog", "CRAFT_DB_ID": _CATALOG,
                    "CRAFT_AUTH_DB": "Authority", "CRAFT_AUTH_DB_ID": _AUTHORITY,
                    "CRAFT_SOURCE": "."}
        authority = SqlSession(_opening("Authority", _AUTHORITY, catalog=False))
        catalog = SqlSession(_opening("Catalog", _CATALOG, catalog=True))
        connections = {"Catalog": lambda: catalog, "Authority": lambda: authority}
        with patch.dict(app.os.environ, settings, clear=True), \
                patch.object(app, "connection_factory", side_effect=connections.__getitem__), \
                patch.object(app, "database", side_effect=AssertionError("Schema setup attempted")), \
                patch.object(app, "load_model", return_value=None), patch.object(Rights, "check") as check:
            service, token = app._session(False)
            self.assertEqual((service.db._identity, service.rights.store._identity), (_CATALOG, _AUTHORITY))
            check.assert_called_once_with(token)
            del app.os.environ["CRAFT_DB_ID"]
            with self.assertRaises(KeyError):
                app._session(False)

    def test_fresh_requests_after_revoke_signout_and_reopen(self):
        # Returned rows model SQL responses. Actual admission and binding code consume them.
        catalog_checks = _opening("Catalog", _CATALOG, catalog=True)
        authority_checks = _opening("Authority", _AUTHORITY, catalog=False)
        catalog_identity = catalog_checks[0]
        authority_identity = authority_checks[0]
        witness = [authority_identity, ("sp_getapplock", [(0,)]), ("sp_releaseapplock", [])]

        def read(actor, rows, *, fulltext=False):
            raw = json.dumps({"actor": actor, "start": 10, "last": 10}) if actor else None
            checks = [catalog_identity, ("DROP TABLE IF EXISTS #Binding", []),
                      ("APPLOCK_TEST", lambda params: self._binding(params, actor or "first", raw))]
            if actor:
                checks.append(("CREATE TABLE #Allowed", lambda params: self._policy(params, actor)))
                if fulltext:
                    checks.append(("FROM sys.fulltext_indexes", []))
                else:
                    checks.extend([("COMMIT TRANSACTION", [(0,)]), ("CREATE TABLE #Binding", []),
                                   ("SELECT DISTINCT profile,space", []),
                                   ("SELECT TOP (100) anchor FROM #Pages", rows)])
            return SqlSession(checks + [("USE [Catalog]", [])])

        catalog_sessions = [SqlSession(catalog_checks), read("first", [("page-a",)]),
                            read("second", [("page-b",)]), read("first", []),
                            SqlSession(catalog_checks), read(None, []), read("second", [], fulltext=True)]
        authority_sessions = [SqlSession(authority_checks), *(SqlSession(witness) for _ in range(3)),
                              SqlSession(authority_checks), SqlSession(witness), SqlSession(witness)]
        catalog_connect = iter(catalog_sessions).__next__
        authority_connect = iter(authority_sessions).__next__

        def reopen():
            return (Store.open(catalog_connect, database="Catalog", store_id=_CATALOG, role="catalog"),
                    Store.open(authority_connect, database="Authority", store_id=_AUTHORITY,
                               role="authority"))

        query = {"action": "search", "query": "synthetic"}
        catalog, authority = reopen()
        for reader, hits in (("first", ["page-a"]), ("second", ["page-b"]), ("first", [])):
            with catalog.request(authority, reader, **query) as request:
                self.assertEqual(request.exact(), hits)
        catalog, authority = reopen()
        with self.assertRaises(PermissionError), catalog.request(authority, "first", **query):
            self.fail("Signed-out session was accepted")
        with self.assertRaisesRegex(RuntimeError, "full-text"), catalog.request(
                authority, "second", fulltext=True, **query):
            self.fail("Missing full-text index was accepted")
        for connection in catalog_sessions + authority_sessions:
            self.assertTrue(connection.closed)
            self.assertIsNone(next(connection.checks, None))

    def _binding(self, params, token, raw):
        self.assertEqual((params[1], params[3]), (_AUTHORITY, _CATALOG))
        digest = sha256(token.encode()).hexdigest()
        self.assertEqual(params[2], f'$.sessions."{digest}"')
        return [(raw, 10)]

    def _policy(self, params, actor):
        self.assertEqual(params, (actor, 10))
        return [("test-issuer", 1)]
