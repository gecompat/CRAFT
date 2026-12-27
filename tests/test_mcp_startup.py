"""Exercise both MCP commands with synthetic startup dependencies and real stdio."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


_CONFIGURATION = (
    "MCP session could not start. Check the required settings and approved local files before retrying."
)
_ACCESS = "MCP session could not start. Confirm sign-in and access with the operator before retrying."
_UNKNOWN = "MCP session could not start. The cause is undetermined. Ask the operator to check the local setup."

_ENTRY = """
import os
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pymssql
from craft_shared import embeddings
from craft_app import service
from craft_app.accounts import LocalAccounts
from craft_app.store import Store

module, scenario, *arguments = sys.argv[1:]
reached = set()

def unexpected_sql(*args, **kwargs):
    reached.add("sql")
    raise AssertionError("Synthetic test attempted SQL")

def open_store(connect, *, database, store_id, role, gate=None):
    reached.add("open")
    print("synthetic setup output")
    if scenario == "unknown-key":
        raise KeyError("private synthetic backend context")
    if scenario == "unknown-permission":
        raise PermissionError("private synthetic backend context")
    store = Store()
    store._identity = role
    return store

def authenticate(*args):
    reached.add("authenticate")
    if scenario in {"missing-account", "denied-account"}:
        raise PermissionError("private synthetic " + scenario)
    return "synthetic-token"

real_digest = service.digest
def digest(data):
    if data == b"synthetic model":
        return "ca456c06b3a9505ddfd9131408916dd79290368331e7d76bb621f1cba6bc8665"
    if data == b"synthetic tokenizer":
        return "0b44a9d7b51c3c62626640cda0e2c2f70fdacdc25bbbd68038369d14ebdf4c39"
    return real_digest(data)

sys.argv[:] = [module, *arguments]
try:
    with (patch.object(pymssql, "connect", unexpected_sql),
          patch.object(Store, "open", side_effect=open_store),
          patch.object(service.Rights, "check", side_effect=authenticate),
          patch.object(LocalAccounts, "for_launcher",
                       return_value=SimpleNamespace(sign_in_from_os=authenticate)),
          patch.object(service, "digest", digest),
          patch.object(embeddings, "Embedder", return_value=object())):
        runpy.run_module(module, run_name="__main__", alter_sys=True)
finally:
    assert "sql" not in reached
    if scenario in {"missing-account", "denied-account", "success", "transport"}:
        assert "authenticate" in reached
    if scenario.startswith("unknown"):
        assert "open" in reached and "authenticate" not in reached
"""

_COMMANDS = {
    "direct": ("craft_app.__main__", "mcp"),
    "launcher": ("craft_app.account_launcher", "launch", "mcp"),
}
_INITIALIZE = b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}\n'


class MCPStartupTests(unittest.TestCase):
    def run_command(self, command, scenario, *options, data=b"", closed_pipe=False):
        module, *arguments = _COMMANDS[command]
        with TemporaryDirectory(prefix="mcp-start-") as directory:
            local = Path(directory)
            settings = {key: value for key, value in os.environ.items() if not key.upper().startswith("CRAFT_")}
            settings.update(
                CRAFT_DB="synthetic-catalog", CRAFT_DB_ID="synthetic-catalog-id",
                CRAFT_AUTH_DB="synthetic-authority", CRAFT_AUTH_DB_ID="synthetic-authority-id",
                CRAFT_HOST="unused-synthetic-host", CRAFT_USER="synthetic-operator",
                CRAFT_PASSWORD="synthetic-credential", CRAFT_SOURCE=directory, CRAFT_MODEL=directory,
                PYTHONDONTWRITEBYTECODE="1",
            )
            if command == "direct":
                settings["CRAFT_TOKEN"] = "synthetic-token"
            if scenario == "missing-setting":
                del settings["CRAFT_AUTH_DB_ID"]
            if scenario == "same-database":
                settings["CRAFT_DB"] = settings["CRAFT_AUTH_DB"]
            if scenario != "missing-model":
                (local / "model.onnx").write_bytes(
                    b"unapproved synthetic model" if scenario == "rejected-model" else b"synthetic model")
            (local / "tokenizer.json").write_bytes(b"synthetic tokenizer")
            invocation = [sys.executable, "-B", "-c", _ENTRY, module, scenario, *arguments, *options]
            if not closed_pipe:
                return subprocess.run(invocation, input=data, capture_output=True, env=settings, timeout=30)
            reader, writer = os.pipe()
            os.close(reader)
            try:
                return subprocess.run(invocation, input=data, stdout=writer, stderr=subprocess.PIPE,
                                      env=settings, timeout=30)
            finally:
                os.close(writer)

    def assert_notice(self, result, message):
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr.decode("ascii").splitlines(), [message])

    def test_confirmed_configuration_errors(self):
        for command in _COMMANDS:
            for scenario in ("missing-setting", "same-database", "missing-model", "rejected-model"):
                with self.subTest(command=command, scenario=scenario):
                    self.assert_notice(self.run_command(command, scenario), _CONFIGURATION)

    def test_signin_denials_are_neutral(self):
        for command in _COMMANDS:
            with self.subTest(command=command):
                missing = self.run_command(command, "missing-account")
                denied = self.run_command(command, "denied-account")
                self.assert_notice(missing, _ACCESS)
                self.assert_notice(denied, _ACCESS)
                self.assertEqual(missing.stderr, denied.stderr)

    def test_unknown_backend_causes_are_not_classified_by_exception_type(self):
        for command in _COMMANDS:
            for scenario in ("unknown-key", "unknown-permission"):
                with self.subTest(command=command, scenario=scenario):
                    self.assert_notice(self.run_command(command, scenario), _UNKNOWN)

    def test_successful_start_preserves_protocol_and_exit_status(self):
        for command in _COMMANDS:
            with self.subTest(command=command):
                result = self.run_command(command, "success", data=_INITIALIZE)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stderr, b"")
                reply = json.loads(result.stdout)
                self.assertEqual(reply["id"], 1)
                self.assertEqual(reply["result"]["serverInfo"]["name"], "craft-universe")

    def test_closed_output_pipe_reports_only_safe_stderr_at_both_entry_points(self):
        message = ("MCP reply delivery could not be confirmed. The session ended. "
                   "Check the connection before starting a new request.")
        for command in _COMMANDS:
            with self.subTest(command=command):
                result = self.run_command(command, "transport", data=_INITIALIZE, closed_pipe=True)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr.decode("ascii").splitlines(), [message])

    def test_existing_usage_error_preserves_exit_status(self):
        result = self.run_command("direct", "usage", "--supervised")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"Supervision and package probes require a configured portal.", result.stderr)
