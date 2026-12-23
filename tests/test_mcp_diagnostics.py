"""Verify in-process MCP diagnostics and unchanged public replies."""

import json
import unittest
from unittest.mock import Mock, patch

from craft_app import mcp


class Evidence:
    def search(self, token, query, mode):
        if query == "timeout":
            raise TimeoutError("private backend details")
        if query == "broken":
            raise RuntimeError("private backend details")
        if query == "encoding":
            return {"hits": [float("nan")], "partial": True}
        return {"hits": ["synthetic evidence"], "partial": query == "partial"}

    def open(self, token, anchor):
        if anchor == "missing":
            raise LookupError("private source details")
        raise PermissionError("private source details")

    def knowledge_request(self, token, operation, value, *, before_send):
        def verify():
            raise PermissionError("private scope details")

        before_send(verify)
        return {"text": "revoked content"}


class MCPDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.observed = []
        self.session = mcp._Session(Evidence(), "private bearer", diagnostic_sink=self.observed.append)

    def send(self, method, params, *, encode=False):
        request = {"jsonrpc": "2.0", "id": "private request ID", "method": method, "params": params}
        return self.session.respond(json.dumps(request).encode(), encode=encode)

    def start(self):
        self.send("initialize", {"protocolVersion": mcp.PROTOCOL})
        self.session.respond(b'{"jsonrpc":"2.0","method":"notifications/initialized"}')

    def call(self, operation, *, encode=False, **args):
        return self.send("tools/call", {"name": operation, "arguments": args}, encode=encode)

    def test_denials_are_indistinguishable_and_never_refer_the_client(self):
        self.start()
        missing = self.call("open", anchor="missing")
        denied = self.call("open", anchor="denied")
        self.assertEqual(missing, denied)
        self.assertEqual(missing["result"], {
            "isError": True, "content": [{"type": "text", "text": "Unavailable."}],
        })
        first, second = self.session.diagnostics()
        self.assertNotEqual(first["reference"], second["reference"])
        self.assertEqual({k: v for k, v in first.items() if k != "reference"},
                         {k: v for k, v in second.items() if k != "reference"})
        self.assertEqual(first["cause"], "Cause undetermined.")
        self.assertEqual(first["operation"], "open")
        self.assertNotIn(first["reference"], str(missing))
        self.assertNotIn(second["reference"], str(denied))
        self.assertNotIn("private", str(self.observed))

    def test_protocol_errors_use_only_known_operations_and_preserve_codes(self):
        self.assertEqual(self.session.respond(b"{private")["error"]["code"], -32700)
        self.assertEqual(self.send("tools/list", {})["error"]["code"], -32002)
        self.start()
        self.assertEqual(self.send("private method", {})["error"]["code"], -32601)
        self.assertEqual(self.call("private tool", query="private query")["error"]["code"], -32602)
        self.assertEqual(self.call("search", query=4)["error"]["code"], -32602)
        events = self.session.diagnostics()
        self.assertEqual([event["operation"] for event in events],
                         ["request", "tools/list", "request", "tools/call", "search"])
        self.assertEqual(events[0]["message"], "Parse error")
        self.assertNotIn("private", str(events))

    def test_known_timeout_and_unknown_failure_have_the_same_public_reply(self):
        self.start()
        timed_out = self.call("search", query="timeout")
        broken = self.call("search", query="broken")
        self.assertEqual(timed_out, broken)
        self.assertEqual(broken["error"], {"code": -32603, "message": "Request failed"})
        timeout, unknown = self.session.diagnostics()
        self.assertEqual((timeout["category"], unknown["category"]), ("timeout", "failed"))
        self.assertEqual(unknown["cause"], "Cause undetermined.")
        self.assertNotIn("private", str(self.observed))

    def test_partial_is_preserved_and_invalid_encoding_never_leaks_evidence(self):
        self.start()
        self.call("search", query="ordinary")
        self.assertEqual(self.session.diagnostics(), ())
        partial = json.loads(self.call("search", query="partial", encode=True))
        self.assertEqual(partial["result"]["structuredContent"],
                         {"hits": ["synthetic evidence"], "partial": True})
        self.assertNotIn("reference", str(partial))
        bad = json.loads(self.call("search", query="encoding", encode=True))
        self.assertEqual(bad["error"], {"code": -32603, "message": "Request failed"})
        self.assertEqual([event["category"] for event in self.observed], ["partial", "encoding"])
        self.assertNotIn("synthetic evidence", str(self.observed))

    def test_final_access_check_suppresses_result_and_never_reports_private_details(self):
        self.start()
        result = json.loads(self.call("knowledge_open", key="private key", encode=True))["result"]
        self.assertEqual(result, {"isError": True, "content": [{"type": "text", "text": "Unavailable."}]})
        event, = self.session.diagnostics()
        self.assertEqual(event["component"], "mcp.delivery")
        self.assertEqual(event["operation"], "knowledge_open")
        self.assertNotIn("private", str(event))
        self.assertNotIn("revoked content", str(event))

    def test_capture_and_sink_failure_are_nonfatal(self):
        self.start()
        expected = self.call("open", anchor="missing")
        sink = Mock(side_effect=RuntimeError("private sink details"))
        self.session._diagnostic_sink = sink
        self.assertEqual(self.call("open", anchor="missing"), expected)
        sink.assert_called_once()
        self.assertEqual(len(self.session.diagnostics()), 2)
        with patch.object(mcp.secrets, "token_hex", side_effect=OSError("private entropy details")):
            self.assertEqual(self.call("open", anchor="missing"), expected)
            self.assertTrue(self.call("search", query="partial")["result"]["structuredContent"]["partial"])
        self.assertEqual(len(self.session.diagnostics()), 2)

    def test_bounded_snapshot_copies_events_and_expires_at_the_deadline(self):
        journal = mcp._Diagnostics()
        with patch.object(mcp, "monotonic", return_value=100):
            for index in range(129):
                journal.append({"index": index})
        with patch.object(mcp, "monotonic", return_value=699):
            events = journal.snapshot()
            self.assertEqual(len(events), 128)
            self.assertEqual(events[0], {"index": 1})
            events[0]["index"] = -1
            self.assertEqual(journal.snapshot()[0], {"index": 1})
        with patch.object(mcp, "monotonic", return_value=700):
            self.assertEqual(journal.snapshot(), ())
