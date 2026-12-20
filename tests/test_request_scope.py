"""Use independent requests over synthetic PDFs, controlled clocks and local transports."""

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from reportlab.pdfgen.canvas import Canvas

from craft_app import mcp, portal
from craft_app.clients_check import _portal, _post
from craft_app.service import Catalog, Rights
from craft_app.store import Store


class Model:
    def encode(self, texts, profile, query=False):
        return [[1.0] + [0.0] * 383 for _ in texts]


def write(path, text):
    pdf = Canvas(str(path), invariant=1)
    pdf.drawString(40, 720, text)
    pdf.showPage()
    pdf.save()


def names(result):
    return {hit["document"] for hit in result["hits"]}


class RequestTests(unittest.TestCase):
    def setUp(self):
        area = TemporaryDirectory(prefix="request-" + uuid4().hex + "-")
        self.addCleanup(area.cleanup)
        self.root = Path(area.name)
        self.rights = Rights(Store())
        self.rights.change("reader", ["first"])
        self.token = self.rights.issue("reader")
        self.catalog = Catalog(Store(), self.rights, self.root, Model())
        for label in ("first", "other"):
            write(self.root / f"{label}.pdf", "Spare valve")
            self.catalog.ingest(label, f"{label}.pdf")

    def search(self):
        return self.catalog.search(self.token, "valve")

    def during(self, barrier, request, update):
        stopped, resume = Event(), Event()

        def pause(step):
            if step == barrier and not stopped.is_set():
                stopped.set()
                if not resume.wait(5):
                    raise TimeoutError("Update did not finish")

        self.catalog.checkpoint = pause
        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                running = pool.submit(request)
                try:
                    self.assertTrue(stopped.wait(5))
                    update()
                finally:
                    resume.set()
                return running.result(5)
        finally:
            self.catalog.checkpoint = lambda step: None

    def test_change_during_each_branch_does_not_replace_a_permitted_copy(self):
        with patch.object(self.catalog.db, "load", side_effect=AssertionError), \
                patch.object(self.rights, "session", side_effect=AssertionError):
            for step in ("after_scope", "between_branches", "before_model", "before_output"):
                with self.subTest(step=step):
                    self.rights.change("reader", ["first"])
                    original = self.search()
                    result = self.during(step, self.search,
                                         lambda: self.rights.change("reader", ["other"]))
                    self.assertEqual(result, original)
                    self.assertEqual(names(result), {"first"})
                    self.assertEqual(names(self.search()), {"other"})
                    with self.assertRaises(PermissionError):
                        self.catalog.open(self.token, result["hits"][0]["anchor"])

    def test_newest_group_and_denial_win_only_at_the_next_boundary(self):
        self.rights.group("one", ["first", "other"])
        self.rights.group("two", ["other"])
        assign = lambda: self.rights.policy("reader", groups=["one", "two"], denied=["first"])
        before = self.during("before_output", self.search, assign)
        self.assertEqual(names(before), {"first"})
        self.assertEqual([hit["document"] for hit in self.search()["hits"]], ["other"])
        changed = self.during("between_branches", self.search,
                              lambda: self.rights.policy("reader"))
        self.assertEqual(names(changed), {"other"})
        self.assertEqual(names(self.search()), {"first"})
        self.rights.policy("reader", groups=["one", "two"])
        self.assertEqual(len(self.search()["hits"]), 2)
        self.rights.retire("other")
        self.assertEqual(names(self.search()), {"first"})

    def test_grant_window_is_inclusive_then_exclusive(self):
        with patch.object(time, "time") as clock:
            clock.return_value = 10
            self.token = self.rights.issue("reader")
            self.rights.policy("reader", valid_from=11, valid_until=12)
            self.assertFalse(names(self.search()))
            clock.return_value = 11
            result = self.during("before_model", self.search,
                                 lambda: setattr(clock, "return_value", 12))
            self.assertEqual(names(result), {"first"})
            self.assertFalse(names(self.search()))

    def test_idle_and_absolute_session_expiry_do_not_truncate_a_request(self):
        for elapsed in (900, 28800):
            with self.subTest(elapsed=elapsed), patch.object(time, "time") as clock:
                clock.return_value = 100
                self.token = self.rights.issue("reader")
                if elapsed == 28800:
                    for offset in range(600, elapsed, 600):
                        clock.return_value = 100 + offset
                        self.rights.check(self.token, touch=True)
                result = self.during("before_output", self.search,
                                     lambda: setattr(clock, "return_value", 100 + elapsed))
                self.assertEqual(names(result), {"first"})
                with self.assertRaises(PermissionError):
                    self.search()
                self.token = self.rights.issue("reader")
                self.assertEqual(names(self.search()), {"first"})

    def test_revision_change_cannot_mix_pages_or_substitute_the_new_pdf(self):
        old = self.search()

        def replace():
            write(self.root / "first.pdf", "New valve")
            self.catalog.ingest("first", "first.pdf")

        result = self.during("between_branches", self.search, replace)
        self.assertEqual(result, old)
        self.assertIn("New valve", self.search()["hits"][0]["text"])
        with self.assertRaises(PermissionError):
            self.catalog.open(self.token, old["hits"][0]["anchor"])
        anchor = self.search()["hits"][0]["anchor"]
        with self.assertRaises(PermissionError):
            self.during("after_scope", lambda: self.catalog.open(self.token, anchor),
                        lambda: write(self.root / "first.pdf", "Replacement valve"))

    def test_separate_opens_of_the_same_anchor_get_fresh_decisions(self):
        anchor = self.search()["hits"][0]["anchor"]
        opened = self.during("after_scope", lambda: self.catalog.open(self.token, anchor),
                             lambda: self.rights.change("reader", []))
        self.assertEqual(opened["document"], "first")
        with self.assertRaises(PermissionError):
            self.catalog.open(self.token, anchor)

    def test_lost_route_and_explicit_abort_do_not_retry_an_active_request(self):
        with self.assertRaises(ValueError):
            self.during("before_model", self.search, lambda: self.catalog.available.clear())
        self.catalog.available.add("A")

        def stop(step):
            if step == "between_branches":
                raise InterruptedError()

        self.catalog.checkpoint = stop
        with self.assertRaises(InterruptedError):
            self.search()
        self.catalog.checkpoint = lambda step: None
        self.rights.change("reader", [])
        self.assertFalse(names(self.search()))

    def test_import_guard_runs_once_for_each_new_attempt(self):
        checks = []

        def allow_once():
            checks.append(True)
            return len(checks) == 1

        self.catalog.ingest("copy", "first.pdf", guard=allow_once)
        self.assertEqual(len(checks), 1)
        with self.assertRaises(PermissionError):
            self.catalog.ingest("copy", "first.pdf", guard=allow_once)
        self.assertEqual(len(checks), 2)

    def test_generation_or_source_change_during_admission_runs_no_model(self):
        path = self.root / "first.pdf"
        original = path.read_bytes()
        for operation in ("ingest", "rebuild"):
            for change in ("replacement", "revision", "generation"):
                with self.subTest(operation=operation, change=change):
                    path.write_bytes(original)
                    checks = []

                    def authorize():
                        checks.append(True)
                        if change == "replacement":
                            other = self.root / "replacement.pdf"
                            other.write_bytes(original)
                            other.replace(path)
                        elif change == "revision":
                            write(path, "New valve instruction")
                        else:
                            self.catalog.switch("B")
                        return True

                    before = self.catalog.db.load()[1]["items"]
                    with patch.object(self.catalog.model, "encode") as model, self.assertRaises(PermissionError):
                        if operation == "ingest":
                            self.catalog.ingest("copy", path.name, guard=authorize)
                        else:
                            self.catalog.rebuild("first", "B", guard=authorize)
                    model.assert_not_called()
                    self.assertEqual(checks, [True])
                    self.assertEqual(self.catalog.db.load()[1]["items"], before)

    def test_rebuild_keeps_admission_but_cannot_republish_a_removed_source(self):
        grant = Event()
        grant.set()
        checks = []

        def admitted():
            checks.append(grant.is_set())
            return checks[-1]

        def rebuild():
            self.catalog.rebuild("first", "B", guard=admitted)

        self.during("rebuild", rebuild, grant.clear)
        with self.assertRaises(PermissionError):
            rebuild()
        self.assertEqual(checks, [True, False])
        grant.set()
        with self.assertRaises(RuntimeError):
            self.during("rebuild", rebuild, lambda: self.catalog.remove("first"))
        self.assertNotIn("first", self.catalog.db.load()[1]["items"])
        self.assertFalse(names(self.search()))

    def test_recovery_keeps_durable_rules_and_discards_sessions(self):
        self.rights.group("team", ["first", "other"])
        self.rights.policy("reader", groups=["team"], denied=["first"], valid_until=10**11)
        backup = self.root / "backup"
        key = bytes(range(32))
        self.catalog.export(backup, key)
        proof = self.catalog.confirm(backup, key, self.root / "proof", key[::-1])
        recovered = Rights(Store())
        recovered.recover(proof)
        restored = Catalog(Store(), recovered, self.root, Model())
        restored.restore(backup, key, control=proof)
        with self.assertRaises(PermissionError):
            restored.search(self.token, "valve")
        self.assertEqual(names(restored.search(recovered.issue("reader"), "valve")), {"other"})

    def test_http_and_mcp_keep_no_previous_search_authority(self):
        session = mcp._Session(self.catalog, self.token)

        def call(method, **params):
            frame = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
            return json.loads(session.respond(json.dumps(frame).encode(), encode=True))["result"]

        call("initialize", protocolVersion=mcp.PROTOCOL)
        session.respond(b'{"jsonrpc":"2.0","method":"notifications/initialized"}')
        args = {"query": "valve", "mode": "exact"}

        def rpc():
            return call("tools/call", name="search", arguments=args)["structuredContent"]

        with _portal(self.catalog, self.token) as port:
            def http():
                return _post(port, self.token, "/search", args)

            result = self.during("before_output", http, lambda: self.rights.change("reader", []))
            anchor = result["hits"][0]["anchor"]
            self.assertTrue(call("tools/call", name="open", arguments={"anchor": anchor})["isError"])
            self.assertFalse(names(http()))
            result = self.during("before_output", rpc,
                                 lambda: self.rights.change("reader", ["other"]))
            self.assertFalse(names(result))
            self.assertEqual(names(http()), {"other"})
            self.assertEqual(names(rpc()), {"other"})

            for module, search in ((portal, http), (mcp, rpc)):
                with self.subTest(adapter=module.__name__):
                    self.rights.change("reader", ["first"])
                    changed = []

                    def encode(value, **kwargs):
                        output = json.dumps(value, **kwargs)
                        if module is portal or "result" in value:
                            self.rights.change("reader", ["other"])
                            changed.append(True)
                        return output

                    with patch.object(module, "json", wraps=json) as codec:
                        codec.dumps.side_effect = encode
                        self.assertEqual(names(search()), {"first"})
                    self.assertEqual(changed, [True])
                    self.assertEqual(names(search()), {"other"})
