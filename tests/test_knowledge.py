"""Use a synthetic module boundary. No knowledge package is required."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from craft_app import mcp
from craft_app.__main__ import knowledge_service
from craft_app.clients_check import _portal, _post
from craft_app.knowledge import KnowledgeService, bind_authority
from craft_app.service import Catalog, Rights, digest
from craft_app.store import Store


class Module:
    """Deliberately include private metadata to exercise output projection."""

    def __init__(self, store, guard, current):
        self.store = store
        self.guard = guard
        self.current = current

    def open(self, actor, domain, customer, key):
        if (actor, domain, customer) != ("reader", "maintenance", "south"):
            raise PermissionError
        if key == "note":
            allowed = self.guard(actor, domain, customer, "case", self.store.revision)
        else:
            allowed = key == "lesson" and self.current("case", self.store.revision)
        if not allowed:
            raise KeyError("private source")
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


class KnowledgeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix=f"craft-client-{uuid4().hex}-")
        self.addCleanup(tmp.cleanup)
        self.source = Path(tmp.name) / "case.txt"
        self.source.write_bytes(b"synthetic")
        self.rights = Rights(Store())
        self.rights.change("reader", ["case"])
        self.token = self.rights.issue("reader")
        self.catalog = Catalog(Store(), self.rights, tmp.name)
        item = dict(file=self.source.name, revision=digest(b"synthetic"), online=True)
        self.catalog.db.commit(0, {"items": {"case": item}})
        self.generation = 1
        self.binding = {"craft_issuer": self.rights.store.load()[1]["issuer"]}
        self.store = SimpleNamespace(generation=lambda: self.generation, revision=item["revision"],
                                     read=lambda: self.binding.copy())
        with patch.dict(sys.modules, {"craft_knowledge.core": SimpleNamespace(Knowledge=Module)}):
            self.service = KnowledgeService(self.catalog, self.store, "maintenance", "south")

    def call(self, name="knowledge_open", token=None, **args):
        return mcp.invoke(self.service, token or self.token, name, args)

    def test_source_access_loss_and_independent_release(self):
        self.assertEqual(self.call(key="note"), {"key": "note", "text": "Check the valve."})
        self.rights.change("reader", [])
        self.assertRaises(PermissionError, self.call, key="note")
        self.assertEqual(self.call(key="lesson")["key"], "lesson")
        self.rights.change("reader", ["case"])
        self.assertRaises(PermissionError, self.call, key="note")
        self.assertEqual(self.call(key="note", token=self.rights.issue("reader"))["key"], "note")
        self.source.write_bytes(b"correction")
        self.assertRaises(PermissionError, self.call, key="lesson")
        self.assertRaises(PermissionError, self.call, key="note")

    def test_different_authority_with_identical_names_is_denied(self):
        other = Rights(Store())
        other.change("reader", ["case"])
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
        with patch("craft_app.service.time.time", return_value=10**11):
            self.assertRaises(PermissionError, self.call, key="lesson")
        for field in ("actor", "domain", "customer", "source", "scope"):
            self.assertRaises(mcp.InvalidArguments, self.call, key="lesson", **{field: "other"})
        for value in ("", " ", "\ud800", "q" * 1025, None, 1):
            self.assertRaises(mcp.InvalidArguments, self.call, "knowledge_search", query=value)
        self.assertRaises(mcp.InvalidArguments, self.call, "knowledge_skills", key="fake")
        self.assertRaises(mcp.InvalidArguments, mcp.invoke, self.catalog, self.token,
                          "knowledge_open", {"key": "lesson"})

    def test_changed_authority_blocks_output(self):
        self.catalog.checkpoint = lambda step: self.rights.change("reader", [])
        self.assertRaises(PermissionError, self.call, key="note")

    def test_changed_knowledge_blocks_output(self):
        def withdraw(step):
            self.generation += 1
        self.catalog.checkpoint = withdraw
        self.assertRaises(PermissionError, self.call, "knowledge_run", key="skill")

    def test_changed_file_blocks_output(self):
        self.catalog.checkpoint = lambda step: self.source.unlink()
        self.assertRaises(PermissionError, self.call, "knowledge_search", query="valve")

    def test_module_failure_does_not_break_pdf_search(self):
        self.store.generation = lambda: 1 / 0
        self.assertRaises(PermissionError, self.call, key="lesson")
        self.rights.change("reader", [])
        result = mcp.invoke(self.service, self.token, "search", {"query": "x", "mode": "exact"})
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
            self.assertEqual(service.knowledge_request(self.token, "knowledge_open", "lesson")["key"],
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
            for name, args, expected in [
                ("knowledge_search", {"query": "valve"}, "hits"),
                ("knowledge_open", {"key": "lesson"}, "text"),
                ("knowledge_skills", {}, "skills"),
                ("knowledge_skill", {"key": "skill"}, "claim"),
                ("knowledge_run", {"key": "skill"}, "text"),
            ]:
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
