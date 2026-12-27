"""Verify reference-client failure handling with isolated local process pipes."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import TimeoutError as ReplyTimeout
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from craft_app import probe


_CHILD = """
import json
import os
import sys
import time

from craft_app import mcp

scenario, audit = sys.argv[1:3]
tool_results = json.loads(sys.argv[3]) if scenario == "tool-results" else {}
print("synthetic private detail", file=sys.stderr, flush=True)

def record(event):
    with open(audit, "a", encoding="ascii") as stream:
        stream.write(event + "\\n")

if scenario == "startup":
    sys.exit(1)

session = mcp._Session(None, "synthetic")
for line in sys.stdin.buffer:
    request = json.loads(line)
    method = request["method"]
    record(method)
    if method == "tools/call":
        if scenario == "tool-results":
            print(json.dumps({"jsonrpc": "2.0", "id": request["id"],
                              "result": tool_results[request["params"]["name"]]}), flush=True)
            continue
        if scenario == "drop":
            sys.exit(7)
        if scenario == "timeout":
            sys.stdin.buffer.read()
            record("eof")
            time.sleep(8)
            break
    response = session.respond(line)
    if scenario == "closed-input" and method == "tools/list":
        os.close(sys.stdin.fileno())
        print(json.dumps(response), flush=True)
        time.sleep(8)
        break
    if response is not None:
        print(json.dumps(response), flush=True)
"""

_SETUP = ["initialize", "notifications/initialized", "tools/list"]


class ProbeProcessTests(unittest.TestCase):
    def setUp(self):
        self.contexts = ExitStack()
        area = self.contexts.enter_context(tempfile.TemporaryDirectory())
        self.audit = Path(area) / "events.txt"
        self.popen = subprocess.Popen
        self.processes = []
        self.addCleanup(self.cleanup_processes)

    def cleanup_processes(self):
        try:
            for process in self.processes:
                if process.poll() is None:
                    subprocess.Popen.kill(process)
                    subprocess.Popen.wait(process, timeout=5)
        finally:
            self.contexts.close()

    def start(self, *args, **kwargs):
        process = self.popen(*args, **kwargs)
        self.processes.append(process)
        return process

    def run_child(self, scenario, *, results=None):
        interpreter = Path(sys.executable)
        if os.name == "nt" and sys.prefix != sys.base_prefix:
            # Use the real child process so a Windows venv launcher holds no pipe handles.
            interpreter = Path(sys.base_prefix) / interpreter.name
        command = [interpreter, "-B", "-c", _CHILD, scenario, str(self.audit)]
        if results is not None:
            command.append(json.dumps(results))
        source = str(Path(probe.__file__).resolve().parents[1])
        env = dict(os.environ, PYTHONPATH=source)
        with patch.object(probe.subprocess, "Popen", side_effect=self.start):
            return probe.run(command, "synthetic query", env=env)

    def assert_reaped(self, expected_exit=None, *, process=None):
        if process is None:
            process, = self.processes
        self.assertIsNotNone(process.poll())
        if expected_exit is not None:
            self.assertEqual(process.returncode, expected_exit)
        self.assertTrue(process.stdin.closed)
        self.assertTrue(process.stdout.closed)

    def events(self):
        return self.audit.read_text(encoding="ascii").splitlines()

    def test_unusable_search_success_reply_never_opens_or_leaks_fields(self):
        private = "synthetic private response detail"
        cases = {
            "missing_result": {},
            "wrong_result_type": {"structuredContent": private},
            "wrong_hits_type": {"structuredContent": {"hits": {"anchor": private}}},
            "wrong_hit_type": {"structuredContent": {"hits": [private]}},
            "missing_anchor": {"structuredContent": {"hits": [{"text": private}]}},
            "wrong_anchor_type": {"structuredContent": {"hits": [{"anchor": {"text": private}}]}},
            "empty_anchor": {"structuredContent": {"hits": [{"anchor": " "}]}},
            "unencodable_anchor": {"structuredContent": {"hits": [{"anchor": "\ud800"}]}},
            "wrong_error_flag": {"isError": private, "structuredContent": {"hits": []}},
        }
        for label, reply in cases.items():
            with self.subTest(label=label):
                self.audit = self.audit.with_name(label + ".txt")
                started = len(self.processes)
                guidance = "unusable response during search.*Check the local server"
                with self.assertRaisesRegex(RuntimeError, guidance) as failure:
                    self.run_child("tool-results", results={"search": reply})
                self.assertNotIn(private, str(failure.exception))
                self.assertEqual(self.events(), _SETUP + ["tools/call"])
                process, = self.processes[started:]
                self.assert_reaped(0, process=process)

    def test_unusable_open_success_reply_preserves_safe_search_progress(self):
        private = "synthetic private response detail"
        search = {"structuredContent": {"hits": [{"anchor": "reference", "text": private}], "partial": True}}
        png = {"type": "image", "mimeType": "image/png", "data": "synthetic-encoded-image"}
        cases = {
            "missing_open_result": {"content": [png]},
            "wrong_open_result_type": {"structuredContent": private, "content": [png]},
            "missing_content": {"structuredContent": {}},
            "wrong_content_type": {"structuredContent": {}, "content": private},
            "wrong_content_item": {"structuredContent": {}, "content": [private, png]},
            "missing_image": {"structuredContent": {}, "content": [{"type": "text", "text": private}]},
            "missing_image_data": {"structuredContent": {}, "content": [{"type": "image", "mimeType": "image/png"}]},
            "wrong_image_data_type": {"structuredContent": {}, "content": [png | {"data": {"text": private}}]},
            "empty_image_data": {"structuredContent": {}, "content": [png | {"data": " "}]},
            "duplicate_png": {"structuredContent": {}, "content": [png, png]},
        }
        for label, reply in cases.items():
            with self.subTest(label=label):
                self.audit = self.audit.with_name(label + ".txt")
                started = len(self.processes)
                guidance = "unusable response during page opening.*search response was received"
                with self.assertRaisesRegex(RuntimeError, guidance) as failure:
                    self.run_child("tool-results", results={"search": search, "open": reply})
                self.assertNotIn(private, str(failure.exception))
                self.assertEqual(self.events(), _SETUP + ["tools/call", "tools/call"])
                process, = self.processes[started:]
                self.assert_reaped(0, process=process)

    def test_unavailable_open_reply_remains_neutral_without_inspecting_its_content(self):
        report = {"hits": [{"anchor": "reference"}], "partial": True}
        missing_or_hidden = {"isError": True, "content": [{"type": "text", "text": "synthetic private detail"}]}
        with self.assertRaises(PermissionError) as failure:
            self.run_child("tool-results", results={"search": {"structuredContent": report}, "open": missing_or_hidden})
        self.assertEqual(str(failure.exception), "Unavailable.")
        self.assertEqual(self.events(), _SETUP + ["tools/call", "tools/call"])
        self.assert_reaped(0)

    def test_missing_executable_has_safe_launch_error(self):
        missing = self.audit.parent / "synthetic private executable"
        with self.assertRaisesRegex(FileNotFoundError, "No session was started") as failure:
            probe.run([str(missing)], "synthetic query")
        self.assertNotIn(str(missing), str(failure.exception))

    def test_early_exit_has_safe_startup_error(self):
        with self.assertRaisesRegex(RuntimeError, "before the session was ready") as failure:
            self.run_child("startup")
        self.assertNotIn("synthetic private detail", str(failure.exception))
        self.assert_reaped(1)

    def test_closed_output_after_search_has_no_retry(self):
        with self.assertRaisesRegex(RuntimeError, "during search.*delivery is unknown"):
            self.run_child("drop")
        self.assertEqual(self.events(), _SETUP + ["tools/call"])
        self.assert_reaped(7)

    def test_closed_input_and_close_failure_still_reap_child(self):
        start = self.start

        def inject(*args, **kwargs):
            process = start(*args, **kwargs)
            close_stdin = process.stdin.close

            def close():
                close_stdin()
                raise OSError("synthetic close detail")

            self.contexts.enter_context(patch.object(process.stdin, "close", side_effect=close))
            return process

        with patch.object(self, "start", side_effect=inject), patch.object(probe, "_EXIT_TIMEOUT", .25):
            with self.assertRaisesRegex(OSError, "during search.*delivery is unknown") as failure:
                self.run_child("closed-input")
        self.assertNotIn("synthetic close detail", str(failure.exception))
        self.assertEqual(self.events(), _SETUP)
        self.assert_reaped()
        self.assertNotEqual(self.processes[0].returncode, 0)

    def test_response_deadline_still_closes_input_and_reaps_child(self):
        with patch.object(probe, "_REPLY_TIMEOUT", 1), patch.object(probe, "_EXIT_TIMEOUT", .25):
            with self.assertRaisesRegex(ReplyTimeout, "timed out during search.*delivery is unknown"):
                self.run_child("timeout")
        self.assertEqual(self.events(), _SETUP + ["tools/call", "eof"])
        self.assert_reaped()
        self.assertNotEqual(self.processes[0].returncode, 0)

    def test_kill_failure_keeps_timeout_and_never_uses_unbounded_wait(self):
        start = self.start
        waits = []

        def inject(*args, **kwargs):
            process = start(*args, **kwargs)
            wait = process.wait

            def bounded_wait(timeout=None):
                waits.append(timeout)
                if timeout is None:
                    self.fail("Process cleanup must use a bounded wait.")
                return wait(timeout=timeout)

            self.contexts.enter_context(patch.object(process, "wait", side_effect=bounded_wait))
            self.contexts.enter_context(patch.object(process, "kill", side_effect=OSError("synthetic kill detail")))
            return process

        with patch.object(self, "start", side_effect=inject):
            with patch.object(probe, "_REPLY_TIMEOUT", 1), patch.object(probe, "_EXIT_TIMEOUT", .25):
                with self.assertRaisesRegex(ReplyTimeout, "timed out during search") as failure:
                    self.run_child("timeout")
        self.assertNotIn("synthetic kill detail", str(failure.exception))
        self.assertEqual(waits, [.25, .25])
        self.assertEqual(self.events(), _SETUP + ["tools/call", "eof"])
        self.assertIsNone(self.processes[0].poll())
