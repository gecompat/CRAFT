"""Verify terminal stdio failures without sending input to a foreign process."""

import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from craft_app import mcp


_PING = b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n'


class Input:
    def __init__(self, chunks, *, failure=None):
        self.chunks = iter(chunks)
        self.failure = failure
        self.reads = 0

    def __iter__(self):
        return self

    def __next__(self):
        self.reads += 1
        try:
            return next(self.chunks)
        except StopIteration:
            if self.failure is not None:
                raise self.failure
            raise


class Output:
    def __init__(self, *, write_failure=None, flush_failure=None, short=None):
        self.write_failure = write_failure
        self.flush_failure = flush_failure
        self.short = short
        self.data = bytearray()
        self.writes = self.flushes = 0

    def write(self, data):
        self.writes += 1
        if self.write_failure is not None and (not self.short or self.writes > 1):
            raise self.write_failure
        chunk = data[:self.short] if self.short else data
        self.data.extend(chunk)
        return len(chunk)

    def flush(self):
        self.flushes += 1
        if self.flush_failure is not None:
            raise self.flush_failure


class StdioTests(unittest.TestCase):
    def run_session(self, incoming, outgoing, sink=None):
        with (patch.object(mcp.sys, "stdin", SimpleNamespace(buffer=incoming)),
              patch.object(mcp.sys, "stdout", SimpleNamespace(buffer=outgoing))):
            return mcp.run(object(), "synthetic-token", diagnostic_sink=sink)

    def assert_transport(self, events, operation, *, delivery_uncertain):
        event, = events
        self.assertEqual((event["operation"], event["component"], event["category"], event["code"]),
                         (operation, "mcp.stdio", "transport", None))
        self.assertRegex(event["reference"], r"^[0-9a-f]{32}$")
        self.assertIn("The session ended.", event["message"])
        self.assertEqual("delivery could not be confirmed" in event["message"], delivery_uncertain)
        self.assertNotIn("private synthetic detail", repr(event))
        self.assertNotIn("synthetic-token", repr(event))

    def test_eof_and_short_writes_preserve_the_normal_reply(self):
        events = []
        incoming, outgoing = Input([_PING]), Output(short=3)
        self.assertIsNone(self.run_session(incoming, outgoing, events.append))
        self.assertEqual(json.loads(outgoing.data), {"jsonrpc": "2.0", "id": 1, "result": {}})
        self.assertEqual(outgoing.flushes, 1)
        self.assertGreater(outgoing.writes, 1)
        self.assertEqual(incoming.reads, 2)
        self.assertEqual(events, [])

    def test_read_failure_ends_the_session_and_preserves_the_original_error(self):
        failure = OSError("private synthetic detail")
        incoming, outgoing = Input([_PING], failure=failure), Output()
        events = []
        with self.assertRaises(OSError) as caught:
            self.run_session(incoming, outgoing, events.append)
        self.assertIs(caught.exception, failure)
        self.assertEqual(outgoing.flushes, 1)
        self.assertEqual(incoming.reads, 2)
        self.assert_transport(events, "read", delivery_uncertain=False)
        self.assertEqual(events[0]["cause"], "Cause undetermined.")

    def test_write_failure_after_an_accepted_prefix_never_resends_it(self):
        failure = BrokenPipeError("private synthetic detail")
        incoming, outgoing = Input([_PING, _PING]), Output(short=3, write_failure=failure)
        events = []
        with self.assertRaises(BrokenPipeError) as caught:
            self.run_session(incoming, outgoing, events.append)
        self.assertIs(caught.exception, failure)
        self.assertEqual(bytes(outgoing.data), b'{"j')
        self.assertEqual((outgoing.writes, outgoing.flushes, incoming.reads), (2, 0, 1))
        self.assert_transport(events, "write", delivery_uncertain=True)
        self.assertEqual(events[0]["cause"], "The stream reported a broken pipe.")

    def test_flush_failure_leaves_delivery_unconfirmed_without_resending(self):
        failure = BrokenPipeError("private synthetic detail")
        incoming, outgoing = Input([_PING, _PING]), Output(flush_failure=failure)
        events = []
        with self.assertRaises(BrokenPipeError) as caught:
            self.run_session(incoming, outgoing, events.append)
        self.assertIs(caught.exception, failure)
        self.assertEqual(json.loads(outgoing.data)["id"], 1)
        self.assertEqual((outgoing.writes, outgoing.flushes, incoming.reads), (1, 1, 1))
        self.assert_transport(events, "flush", delivery_uncertain=True)

    def test_diagnostic_failure_cannot_mask_the_transport_error(self):
        failure = OSError("private synthetic detail")

        def broken_sink(_):
            raise RuntimeError("private diagnostic detail")

        session = mcp._Session(object(), "synthetic-token", diagnostic_sink=broken_sink)
        with (patch.object(mcp, "_Session", return_value=session),
              self.assertRaises(OSError) as caught):
            self.run_session(Input([_PING]), Output(flush_failure=failure), broken_sink)
        self.assertIs(caught.exception, failure)
        self.assert_transport(session.diagnostics(), "flush", delivery_uncertain=True)

        events = []
        with (patch.object(mcp._Diagnostics, "append", side_effect=RuntimeError),
              self.assertRaises(OSError) as caught):
            self.run_session(Input([_PING]), Output(write_failure=failure), events.append)
        self.assertIs(caught.exception, failure)
        self.assertEqual(events, [])
