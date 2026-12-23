"""Exercise both local transports with synthetic evidence and no external services."""

import json
import os
import subprocess
import sys
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from craft_app import mcp, portal, probe


class Evidence:
    def search(self, token, query, mode):
        if token != "example":
            raise PermissionError("hidden context")
        if query == "error":
            raise RuntimeError("hidden context")
        if query == "internal timeout":
            raise TimeoutError("hidden context")
        hits = [] if query == "none" else [{
            "document": "Example", "revision": "1", "page": 2,
            "text": query, "score": 1.0, "anchor": "ref",
        }]
        return {"hits": hits, "partial": mode == "semantic"}

    def open(self, token, anchor):
        if token != "example" or anchor == "denied":
            raise PermissionError("hidden context")
        if anchor != "ref":
            raise KeyError("hidden context")
        return {
            "document": "Example", "revision": "1", "page": 2, "text": "Résumé",
            "image": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk"
                     "+A8AAQUBAScY42YAAAAASUVORK5CYII=",
        }


class PortalTests(unittest.TestCase):
    def setUp(self):
        server = portal.serve(Evidence(), "example")
        self.server = server
        self.addCleanup(server.server_close)
        self.host, self.port = server.server_address
        thread = threading.Thread(target=server.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)

    def send(self, path, body=None, **headers):
        defaults = {
            "Content-Type": "application/json",
            "Origin": f"http://127.0.0.1:{self.port}",
            "Authorization": "Bearer example",
        }
        defaults.update(headers)
        connection = HTTPConnection(self.host, self.port, timeout=5)
        try:
            if body is None:
                connection.request("GET", path, headers=headers)
            else:
                raw = body if isinstance(body, bytes) else json.dumps(body).encode()
                connection.request("POST", path, raw, defaults)
            reply = connection.getresponse()
            self.reference = reply.getheader("CRAFT-Reference")
            self.outcome = reply.getheader("CRAFT-Outcome")
            self.assertEqual(reply.getheader("Cache-Control"), "no-store")
            self.assertIn("frame-ancestors 'none'", reply.getheader("Content-Security-Policy"))
            return reply.status, reply.read().decode("utf-8")
        finally:
            connection.close()

    def test_ui_and_evidence(self):
        self.assertEqual(self.host, "127.0.0.1")
        status, html = self.send("/")
        self.assertEqual(status, 200)
        self.assertNotIn("example", html)
        self.assertNotIn("innerHTML", html)
        for mode in ("exact", "semantic", "hybrid"):
            self.assertIn(f'value="{mode}"', html)
            status, body = self.send("/search", {"query": "東京<script>", "mode": mode})
            self.assertEqual(status, 200)
            result = json.loads(body)
            self.assertEqual(result["partial"], mode == "semantic")
            self.assertEqual(result["hits"][0]["text"], "東京<script>")
        status, body = self.send("/open", {"anchor": result["hits"][0]["anchor"]})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), Evidence().open("example", "ref"))

    def test_local_origin_and_bearer(self):
        for headers, status in [
            ({"Origin": "null"}, 403), ({"Origin": ""}, 403),
            ({"Origin": "http://localhost"}, 403), ({"Host": "invalid.example"}, 403),
            ({"Authorization": "Bearer different"}, 401), ({"Authorization": ""}, 401),
        ]:
            with self.subTest(headers=headers):
                self.assertEqual(self.send("/search", {"query": "x"}, **headers)[0], status)
        self.assertEqual(self.send("/", Host="invalid.example")[0], 403)
        self.assertEqual(self.send("/?token=example")[0], 404)
        with self.assertRaises(ValueError):
            portal.serve(Evidence(), "")

    def test_invalid_or_unavailable(self):
        for body in (b"{", b"\xff", b" " * 65537, [], {}, {"query": " "},
                     {"query": "x", "mode": "bad"}, {"query": "x", "user": "other"}):
            with self.subTest(payload=str(body)[:30]):
                self.assertEqual(self.send("/search", body)[0], 400)
        self.assertEqual(self.send("/open", {"anchor": "ref", "token": "other"})[0], 400)
        denied = self.send("/open", {"anchor": "denied"})
        self.assertEqual(denied[0], 403)
        self.assertIsNone(self.reference)
        self.assertEqual(self.send("/open", {"anchor": "missing"}), denied)
        self.assertIsNone(self.reference)
        events = self.server.diagnostics()[-2:]
        self.assertEqual(events[0] | {"reference": events[1]["reference"]}, events[1])
        status, error = self.send("/search", {"query": "error"})
        self.assertEqual(status, 500)
        self.assertNotIn("hidden context", error + denied[1])
        self.assertEqual(self.server.diagnostics()[-1], {
            "reference": self.reference, "operation": "search", "status": 500,
            "category": "failed", "component": "evidence", "cause": "Cause undetermined.",
            "message": "Search could not finish. Try again. If the problem persists, ask the operator for help.",
        })

    def test_partial_authentication_and_health_diagnostics(self):
        status, body = self.send("/search", {"query": "synthetic input", "mode": "semantic"})
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["partial"])
        self.assertRegex(self.reference, r"^[a-f0-9]{32}$")
        event = self.server.diagnostics()[-1]
        self.assertEqual((event["reference"], event["category"], event["message"]),
                         (self.reference, "partial", portal._PARTIAL))
        status, _ = self.send("/search", {"query": "synthetic input"}, Authorization="Bearer other")
        self.assertEqual(status, 401)
        event = self.server.diagnostics()[-1]
        self.assertEqual((event["reference"], event["component"], event["category"]),
                         (self.reference, "session", "credentials"))
        with (patch.object(self.server.gateway, "configured", True),
              patch.object(self.server.service, "rights", SimpleNamespace(
                  check=lambda _: self.fail("synthetic private detail")), create=True)):
            self.assertEqual(self.send("/health")[0], 503)
        event = self.server.diagnostics()[-1]
        self.assertEqual((event["reference"], event["operation"], event["category"]),
                         (self.reference, "health", "not_ready"))
        self.assertNotIn("synthetic", repr(self.server.diagnostics()))

    def test_diagnostics_failure_does_not_change_response(self):
        expected = self.send("/search", {"query": "error"})
        with patch.object(portal.secrets, "token_hex", side_effect=RuntimeError("private detail")):
            self.assertEqual(self.send("/search", {"query": "error"}), expected)
            self.assertIsNone(self.reference)
        status, _ = self.send("/diagnostics")
        self.assertEqual(status, 404)

    def test_internal_timeout_has_actionable_feedback_even_without_diagnostics(self):
        generic = self.send("/search", {"query": "error"})
        self.assertIsNone(self.outcome)
        self.assertEqual(self.send("/search", {"query": "internal timeout"}), generic)
        self.assertEqual(self.outcome, "timeout")
        event = self.server.diagnostics()[-1]
        self.assertEqual((event["reference"], event["category"], event["cause"]),
                         (self.reference, "timeout", "Operation timed out."))
        self.assertEqual(event["message"],
                         "Search could not finish. The request timed out. Try again or ask the operator for help.")
        with patch.object(portal.secrets, "token_hex", side_effect=RuntimeError("private detail")):
            self.assertEqual(self.send("/search", {"query": "internal timeout"}), generic)
            self.assertEqual(self.outcome, "timeout")
            self.assertIsNone(self.reference)

    def test_diagnostics_expire_and_are_bounded(self):
        with patch.object(portal, "monotonic", return_value=100) as clock:
            refs = [self.server._record("search", 500, "failed", "evidence",
                                        "Cause undetermined.", portal._feedback("search", 500))
                    for _ in range(130)]
            current = self.server.diagnostics()
            self.assertEqual([event["reference"] for event in current], refs[2:])
            current[-1]["cause"] = "modified"
            self.assertEqual(self.server.diagnostics()[-1]["cause"], "Cause undetermined.")
            clock.return_value = 700
            self.assertEqual(self.server.diagnostics(), ())

    def test_failed_delivery_returns_the_same_unavailable_response(self):
        def knowledge_request(token, operation, value, *, before_send):
            if value == "missing":
                raise LookupError("internal detail")
            def refuse():
                raise PermissionError("internal detail")
            before_send(refuse)
            return {"key": value, "text": "never sent"}

        with (patch.object(self.server, "paths", self.server.paths | {"/knowledge_open"}),
              patch.object(self.server.service, "knowledge_request", knowledge_request, create=True)):
            failed = self.send("/knowledge_open", {"key": "ref"})
            self.assertEqual(failed[0], 403)
            self.assertIsNone(self.reference)
            self.assertEqual(self.server.diagnostics()[-1]["component"], "delivery")
            self.assertEqual(self.send("/knowledge_open", {"key": "missing"}), failed)
            self.assertIsNone(self.reference)


class ProtocolTests(unittest.TestCase):
    def test_lifecycle_and_validation(self):
        session = mcp._Session(Evidence(), "example")

        def send(method, **params):
            return session.respond(json.dumps({
                "jsonrpc": "2.0", "id": 3, "method": method, "params": params,
            }).encode())

        self.assertEqual(session.respond(b"{")["error"]["code"], -32700)
        self.assertEqual(session.respond(b"[]")["error"]["code"], -32600)
        self.assertEqual(send("tools/list")["error"]["code"], -32002)
        self.assertEqual(send("ping")["result"], {})
        self.assertEqual(send("initialize", protocolVersion="2025-11-25")
                         ["result"]["protocolVersion"], "2025-11-25")
        self.assertIsNone(session.respond(b'{"jsonrpc":"2.0","method":"notifications/initialized"}'))
        self.assertEqual(send("unknown")["error"]["code"], -32601)
        for name, args in [
            ("search", {"query": "x", "identity": "other"}),
            ("open", {"anchor": "ref", "token": "example"}),
            ("open", {}), ("unknown", {}), ("search", {"query": 1}),
        ]:
            reply = send("tools/call", name=name, arguments=args)
            self.assertEqual(reply["error"]["code"], -32602)
        failure = send("tools/call", name="search", arguments={"query": "error"})
        self.assertEqual(failure["error"]["code"], -32603)
        self.assertNotIn("hidden context", str(failure))

    def test_reference_client_over_stdio(self):
        code = ("import os; from test_interfaces import Evidence; from craft_app import mcp; "
                "mcp.run(Evidence(), os.environ['CRAFT_TOKEN'])")
        command = [sys.executable, "-B", "-c", code]
        roots = [Path(__file__).resolve().parent, Path(mcp.__file__).resolve().parents[1]]
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(map(str, roots)), CRAFT_TOKEN="example")
        initialize = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                 "clientInfo": {"name": "example", "version": "1"}}}
        handshake = subprocess.run(command, env=env, input=json.dumps(initialize) + "\n",
                                   text=True, encoding="utf-8", capture_output=True, check=True, timeout=30)
        reply = json.loads(handshake.stdout)
        self.assertEqual(reply["id"], 1)
        self.assertEqual(reply["result"]["serverInfo"],
                         {"name": "craft-universe", "version": mcp.__version__})
        report = probe.run(command, "東京 – résumé", "semantic", env=env)
        self.assertEqual(report["protocol"], "2025-11-25")
        self.assertEqual(report["tools"], ["search", "open"])
        self.assertTrue(report["search"]["partial"])
        self.assertEqual(report["search"]["hits"][0]["text"], "東京 – résumé")
        self.assertEqual(report["opened"], Evidence().open("example", "ref"))
        self.assertIsNone(probe.run(command, "none", env=env)["opened"])
        for anchor in ("missing", "denied"):
            with self.assertRaises(PermissionError):
                probe.run(command, "test", env=env, anchor=anchor)
        env["CRAFT_TOKEN"] = "other"
        with self.assertRaises(PermissionError):
            probe.run(command, "test", env=env)
