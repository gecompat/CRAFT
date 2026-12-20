"""Use a synthetic module boundary. No knowledge package is required."""

import json
import math
import os
import sys
import tempfile
import unittest
from contextlib import closing
from http.client import HTTPConnection
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from craft_app import mcp, portal
from craft_app.__main__ import knowledge_service
from craft_app.clients_check import _portal, _post
from craft_app.knowledge import KnowledgeService, bind_authority
from craft_app.service import Catalog, Rights, digest
from craft_app.store import Store


class Module:
    """Deliberately include private metadata to exercise output projection."""

    def __init__(self, store, guard, released, *, clock, basis):
        if basis != store.basis():
            raise PermissionError
        self.store = store
        self.guard = guard
        self.released = released
        self.now = clock()

    def open(self, actor, domain, customer, key):
        if (actor, domain, customer) != ("reader", "maintenance", "south"):
            raise PermissionError
        if key == "note":
            allowed = self.guard(actor, domain, customer, "case", self.store.revision)
        else:
            allowed = key == "lesson" and self.released("case", self.store.revision)
        if not allowed:
            raise KeyError("private source")
        for deadline in self.store.deadlines:
            if type(deadline) not in (int, float) or not math.isfinite(deadline) or self.now >= deadline:
                raise PermissionError
        return dict(key=key, text="Check the valve.", source="private source")

    def search(self, *args):
        return [self.open(*args[:-1], "lesson")]

    def skills(self, *args):
        self.open(*args, "lesson")
        return [dict(key="skill", name="Valve check", source="private source")]

    def skill(self, *args):
        return dict(self.skills(*args[:-1])[0], claim="lesson")

    def run_skill(self, *args):
        return self.open(*args[:-1], "lesson")


_READS = [
    ("knowledge_search", {"query": "valve"}, "hits"),
    ("knowledge_open", {"key": "lesson"}, "text"),
    ("knowledge_skills", {}, "skills"),
    ("knowledge_skill", {"key": "skill"}, "claim"),
    ("knowledge_run", {"key": "skill"}, "text"),
]


def _rpc(method, **params):
    return json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()


_START = [_rpc("initialize", protocolVersion=mcp.PROTOCOL),
          b'{"jsonrpc":"2.0","method":"notifications/initialized"}']


def _during_encoding(action):
    def dumps(value, **options):
        body = json.dumps(value, **options)
        action(value)
        return body
    return SimpleNamespace(loads=json.loads, dumps=dumps)


class KnowledgeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix=f"craft-client-{uuid4().hex}-")
        self.addCleanup(tmp.cleanup)
        self.source = Path(tmp.name) / "case.txt"
        self.source.write_bytes(b"synthetic")
        self.rights = Rights(Store())
        self.rights.change("reader", ["case"])
        self.now = 10
        with patch.object(self.rights.store, "now", return_value=self.now):
            self.token = self.rights.issue("reader")
        self.catalog = Catalog(Store(), self.rights, tmp.name)
        item = dict(file=self.source.name, revision=digest(b"synthetic"), online=True)
        self.catalog.db.commit(0, {"items": {"case": item}})
        self.generation = 1
        self.binding = {"craft_issuer": self.rights.store.load()[1]["issuer"]}
        self.store = SimpleNamespace(revision=item["revision"], deadlines=(),
                                     basis=lambda: ("id", self.generation, self.binding.get("craft_issuer")))
        with patch.dict(sys.modules, {"craft_knowledge.core": SimpleNamespace(Knowledge=Module)}):
            self.service = KnowledgeService(self.catalog, self.store, "maintenance", "south",
                                            clock=lambda: self.now)

    def call(self, name="knowledge_open", token=None, **args):
        return mcp.invoke(self.service, token or self.token, name, args)

    def test_source_access_loss_and_independent_release(self):
        self.assertEqual(self.call(key="note"), {"key": "note", "text": "Check the valve."})
        self.rights.change("reader", [])
        self.assertRaises(PermissionError, self.call, key="note")
        self.assertEqual(self.call(key="lesson")["key"], "lesson")
        self.rights.change("reader", ["case"])
        self.assertEqual(self.call(key="note")["key"], "note")
        with patch.object(self.rights.store, "now", return_value=self.now):
            self.assertEqual(self.call(key="note", token=self.rights.issue("reader"))["key"], "note")
        self.source.write_bytes(b"correction")
        self.assertRaises(PermissionError, self.call, key="lesson")
        self.assertRaises(PermissionError, self.call, key="note")

    def test_different_authority_with_identical_names_is_denied(self):
        other = Rights(Store())
        other.change("reader", ["case"])
        with patch.object(other.store, "now", return_value=self.now):
            token = other.issue("reader")
        self.catalog.rights = other
        self.assertRaises(PermissionError, self.call, "knowledge_open", token, key="lesson")
        with patch.dict(sys.modules, {"craft_knowledge.core": SimpleNamespace(Knowledge=Module)}):
            self.assertRaises(PermissionError, KnowledgeService, self.catalog, self.store, "a", "b")
            self.binding.clear()
            self.assertRaises(PermissionError, KnowledgeService, self.catalog, self.store, "a", "b")
        self.store.update = lambda fn: fn(self.binding)
        self.assertRaises(ValueError, bind_authority, self.store, "")
        bind_authority(self.store, other.store.load()[1]["issuer"])
        self.assertRaises(PermissionError, bind_authority, self.store, self.rights.store.load()[1]["issuer"])

    def test_retirement_precedes_catalog_removal(self):
        self.assertEqual(self.call(key="lesson")["key"], "lesson")
        self.rights.retire("case")
        self.assertRaises(PermissionError, self.call, key="lesson")
        self.assertRaises(PermissionError, self.call, "knowledge_run", key="skill")

    def test_session_and_context(self):
        self.assertRaises(PermissionError, self.call, key="lesson", token="other")
        with patch.object(self, "now", 10**11):
            self.assertRaises(PermissionError, self.call, key="lesson")
        for field in ("actor", "domain", "customer", "source", "scope"):
            self.assertRaises(mcp.InvalidArguments, self.call, key="lesson", **{field: "other"})
        for value in ("", " ", "\ud800", "q" * 1025, None, 1):
            self.assertRaises(mcp.InvalidArguments, self.call, "knowledge_search", query=value)
        self.assertRaises(mcp.InvalidArguments, self.call, "knowledge_skills", key="fake")
        self.assertRaises(mcp.InvalidArguments, mcp.invoke, self.catalog, self.token,
                          "knowledge_open", {"key": "lesson"})

    def test_changed_authority_blocks_next_open(self):
        self.catalog.checkpoint = lambda step: self.rights.change("reader", [])
        self.assertEqual(self.call(key="note")["key"], "note")
        self.assertRaises(PermissionError, self.call, key="note")

    def test_changed_generation_blocks_only_inconsistent_admission(self):
        def withdraw(step):
            self.generation += 1
        self.catalog.checkpoint = withdraw
        self.assertEqual(self.call("knowledge_run", key="skill")["key"], "lesson")
        with patch.object(self.store, "basis", side_effect=[self.store.basis(), ("id", 3, None)]):
            self.assertRaises(PermissionError, self.call, "knowledge_run", key="skill")

    def test_changed_file_blocks_output(self):
        self.catalog.checkpoint = lambda step: self.source.unlink()
        self.assertRaises(PermissionError, self.call, "knowledge_search", query="valve")

    def test_expiry_at_next_admission_includes_equality_and_earliest_deadline(self):
        for name, args, _ in _READS:
            for deadlines in [(11, 12.5), (12.5, 11)]:
                with self.subTest(name=name, deadlines=deadlines):
                    self.store.deadlines = deadlines
                    self.now = 10
                    self.catalog.checkpoint = lambda step: None
                    self.assertTrue(self.call(name, **args))
                    self.catalog.checkpoint = lambda step: setattr(self, "now", 11)
                    self.assertTrue(self.call(name, **args))
                    self.assertRaises(PermissionError, self.call, name, **args)

    def test_invalid_deadlines_and_missing_admission_support(self):
        for invalid in [True, float("nan"), float("inf"), "11", None]:
            self.store.deadlines = (invalid,)
            self.assertRaises(PermissionError, self.call, key="lesson")
        self.store.deadlines = ()
        self.service._module = lambda store, **kw: Module(store, **kw)
        self.assertRaises(PermissionError, self.call, key="lesson")

    def test_interleaved_outputs_do_not_share_deadlines(self):
        first, second = [], []
        self.store.deadlines = (11,)
        self.service.knowledge_request(self.token, "knowledge_open", "lesson", before_send=first.append)
        self.store.deadlines = ()
        self.service.knowledge_request(self.token, "knowledge_open", "lesson", before_send=second.append)
        self.now = 11
        first[0]()
        second[0]()

    def test_portal_serialization_does_not_change_admitted_success_headers(self):
        self.store.deadlines = (11,)
        serializer = _during_encoding(lambda value: setattr(self, "now", 11))
        with _portal(self.service, self.token) as port, patch.object(portal, "json", serializer):
            for name, args, _ in _READS:
                self.now = 10
                with self.subTest(name=name), closing(HTTPConnection("127.0.0.1", port, timeout=5)) as http:
                    http.request("POST", "/" + name, json.dumps(args), {
                        "Content-Type": "application/json",
                        "Origin": f"http://127.0.0.1:{port}",
                        "Authorization": "Bearer " + self.token,
                    })
                    with http.getresponse() as reply:
                        body = reply.read()
                        self.assertEqual(reply.status, 200)
                        self.assertEqual(int(reply.getheader("Content-Length")), len(body))
                        self.assertTrue(json.loads(body))
                self.assertRaises(PermissionError, self.call, name, **args)

    def test_mcp_serialization_preserves_admitted_structured_and_text_output(self):
        self.store.deadlines = (11,)
        session = mcp._Session(self.service, self.token)
        for raw in _START:
            session.respond(raw)
        serializer = _during_encoding(lambda value: setattr(self, "now", 11))
        with patch.object(mcp, "json", serializer):
            for name, args, _ in _READS:
                self.now = 10
                reply = session.respond(_rpc("tools/call", name=name, arguments=args))
                result = reply["result"]
                self.assertEqual(result["structuredContent"], json.loads(result["content"][0]["text"]))
                self.assertEqual(session.respond(_rpc("tools/call", name=name, arguments=args)),
                                 mcp._unavailable(1))

    def test_portal_revocation_while_preparing_headers(self):
        finish = portal._Handler.end_headers
        changes = []

        def revoke(handler):
            finish(handler)
            if not changes:
                changes.append(self.rights.change("reader", []))

        with _portal(self.service, self.token) as port, patch.object(portal._Handler, "end_headers", revoke):
            with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as http:
                http.request("POST", "/knowledge_open", json.dumps({"key": "note"}), {
                    "Content-Type": "application/json",
                    "Origin": f"http://127.0.0.1:{port}",
                    "Authorization": "Bearer " + self.token,
                })
                with http.getresponse() as reply:
                    self.assertEqual(reply.status, 200)
                    self.assertEqual(json.load(reply)["key"], "note")
        self.assertEqual(len(changes), 1)
        self.assertRaises(PermissionError, self.call, key="note")

    def test_stdio_expiry_during_outer_encoding(self):
        self.store.deadlines = (11,)
        for name, args, _ in _READS:
            self.now = 10

            def expire(envelope):
                if "structuredContent" in envelope.get("result", {}):
                    self.now = 11

            stream = BytesIO(b"\n".join([*_START, _rpc("tools/call", name=name, arguments=args)]))
            output = BytesIO()
            stdio = SimpleNamespace(stdin=SimpleNamespace(buffer=stream), stdout=SimpleNamespace(buffer=output))
            with patch.object(mcp, "sys", stdio), patch.object(mcp, "json", _during_encoding(expire)):
                mcp.run(self.service, self.token)
            replies = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertEqual(len(replies), 2)
            self.assertIn("structuredContent", replies[-1]["result"])
            self.assertRaises(PermissionError, self.call, name, **args)

    def _during_delivery(self, action, *, key="lesson", blocked=False, denied_next=True):
        session = mcp._Session(self.service, self.token)
        for raw in _START:
            session.respond(raw)
        raw = _rpc("tools/call", name="knowledge_open", arguments={"key": key})
        initial = session.respond(raw)
        self.assertIn("structuredContent", initial["result"])
        with patch.object(mcp, "json", _during_encoding(lambda _: action())):
            self.assertEqual(session.respond(raw), mcp._unavailable(1) if blocked else initial)
        self.assertEqual(session.respond(raw), mcp._unavailable(1) if denied_next else initial)

    def test_knowledge_change_during_encoding(self):
        self._during_delivery(lambda: setattr(self, "generation", 2), denied_next=False)

    def test_no_final_session_check_or_catalog_load(self):
        with patch.object(self.rights, "session", side_effect=AssertionError), patch.object(
                self.catalog.db, "load", side_effect=AssertionError):
            self._during_delivery(lambda: None, denied_next=False)

    def test_authority_binding_loss_during_encoding(self):
        self._during_delivery(self.binding.clear)

    def test_rights_change_during_encoding(self):
        self._during_delivery(lambda: self.rights.change("reader", []), key="note")

    def test_retirement_during_encoding(self):
        self._during_delivery(lambda: self.rights.retire("case"))

    def test_source_disappears_during_encoding(self):
        self._during_delivery(self.source.unlink, blocked=True)

    def test_delivery_context_change_during_encoding(self):
        self._during_delivery(lambda: setattr(self.service, "domain", "other"), blocked=True)

    def test_session_loss_during_encoding(self):
        def drop_session():
            version, state = self.rights.store.load()
            state["sessions"].clear()
            self.rights.store.commit(version, state)
        self._during_delivery(drop_session)

    def test_catalog_change_during_encoding(self):
        def change_catalog():
            version, data = self.catalog.db.load()
            data["items"]["case"]["online"] = False
            self.catalog.db.commit(version, data)
        self._during_delivery(change_catalog)

    def test_module_failure_does_not_break_pdf_search(self):
        self.store.basis = lambda: 1 / 0
        self.assertRaises(PermissionError, self.call, key="lesson")
        self.rights.change("reader", [])
        result = mcp.invoke(self.service, self.rights.issue("reader"), "search", {"query": "x", "mode": "exact"})
        self.assertEqual(result["hits"], [])

    def test_operator_binding(self):
        witness = self.source.with_suffix(".witness")
        witness.touch()
        env = dict(CRAFT_KNOWLEDGE_DB=str(self.source), CRAFT_KNOWLEDGE_WITNESS=str(witness),
                   CRAFT_DOMAIN="maintenance", CRAFT_CUSTOMER="south")
        module_store = SimpleNamespace(open=lambda path, proof: self.store)
        modules = {"craft_knowledge.store": SimpleNamespace(Store=module_store),
                   "craft_knowledge.core": SimpleNamespace(Knowledge=Module)}
        with patch.dict(os.environ, env), patch.dict(sys.modules, modules):
            service = knowledge_service(self.catalog)
            self.assertEqual(service.knowledge_request(self.rights.issue("reader"), "knowledge_open", "lesson")["key"],
                             "lesson")
            os.environ["CRAFT_CUSTOMER"] = ""
            self.assertRaises(ValueError, knowledge_service, self.catalog)
            os.environ["CRAFT_CUSTOMER"] = "south"
            os.environ["CRAFT_KNOWLEDGE_WITNESS"] = str(self.source)
            self.assertRaises(ValueError, knowledge_service, self.catalog)
            os.environ["CRAFT_KNOWLEDGE_WITNESS"] = str(witness)
            witness.unlink()
            self.assertRaises(FileNotFoundError, knowledge_service, self.catalog)

    def test_orphaned_session_is_not_an_identity(self):
        version, state = self.rights.store.load()
        del state["grants"]["reader"]
        self.rights.store.commit(version, state)
        self.assertRaises(PermissionError, self.call, key="lesson")

    def test_http_and_mcp(self):
        session = mcp._Session(self.service, self.token)

        def request(method, **params):
            return session.respond(json.dumps(dict(jsonrpc="2.0", id=1, method=method,
                                                   params=params)).encode())

        request("initialize", protocolVersion=mcp.PROTOCOL)
        session.respond(b'{"jsonrpc":"2.0","method":"notifications/initialized"}')
        names = [tool["name"] for tool in request("tools/list")["result"]["tools"]]
        self.assertEqual(names, ["search", "open", *mcp.KNOWLEDGE])
        with _portal(self.service, self.token) as port:
            for name, args, expected in _READS:
                body = _post(port, self.token, "/" + name, args)
                reply = request("tools/call", name=name, arguments=args)["result"]
                self.assertEqual(body, reply["structuredContent"])
                self.assertIn(expected, body)
                self.assertNotIn("private source", str(reply))
            self.rights.change("reader", [])
            for key in ("note", "missing"):
                args = {"key": key}
                self.assertRaises(PermissionError, _post, port, self.token, "/knowledge_open", args)
                reply = request("tools/call", name="knowledge_open", arguments=args)["result"]
                self.assertTrue(reply["isError"])
                self.assertNotIn("private source", str(reply))
