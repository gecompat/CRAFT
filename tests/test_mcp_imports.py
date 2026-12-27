"""Verify the MCP CLI import boundary with local fault injection."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import subprocess
import sys
import unittest

from craft_app._mcp_startup import _mcp_runtime_imports


_LOAD_FAILED = (
    "MCP session could not start while loading the local runtime. "
    "Ask the operator to check the required runtime dependencies before retrying."
)
_UNKNOWN = "MCP session could not start. The cause is undetermined. Ask the operator to check the local setup."

_ENTRY = """
import importlib
from importlib.abc import Loader, MetaPathFinder
from importlib.machinery import ModuleSpec
import runpy
import sys

mode, kind, module, *arguments = sys.argv[1:]
detail = "synthetic import marker at /private/fixture/runtime"
errors = {
    "missing": ModuleNotFoundError(detail, name="pymssql"),
    "loader": ImportError(detail),
    "native": OSError(detail),
    "unknown": RuntimeError(detail),
}
failure = errors[kind]
sys.modules.pop("pymssql", None)
reached = []

class RuntimeFault(Loader):
    def create_module(self, spec):
        return None

    def exec_module(self, module):
        if mode == "cli":
            print(detail)
            print(detail, file=sys.stderr)
        raise failure

class Finder(MetaPathFinder):
    def find_spec(self, name, *args):
        if name != "pymssql":
            return None
        reached.append(name)
        if kind == "missing":
            raise failure
        return ModuleSpec(name, RuntimeFault())

sys.meta_path.insert(0, Finder())
if mode == "library":
    try:
        importlib.import_module(module)
    except Exception as error:
        assert error is failure and reached == ["pymssql"]
    else:
        raise AssertionError("The library suppressed the import failure.")
else:
    sys.argv[:] = [module, *arguments]
    try:
        runpy.run_module(module, run_name="__main__", alter_sys=True)
    finally:
        assert reached == ["pymssql"]
"""

_COMMANDS = (
    ("craft_app.__main__", "--knowledge", "mcp"),
    ("craft_app.account_launcher", "launch", "--knowledge", "mcp"),
)


class ImportBoundaryTests(unittest.TestCase):
    def test_import_guard_preserves_library_errors_and_restores_streams(self):
        failure = ImportError("private synthetic detail")
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                out, err = StringIO(), StringIO()
                error = SystemExit if enabled else ImportError
                with redirect_stdout(out), redirect_stderr(err), self.assertRaises(error) as caught:
                    with _mcp_runtime_imports(enabled):
                        print("synthetic setup")
                        print("synthetic setup", file=sys.stderr)
                        raise failure
                if enabled:
                    self.assertEqual(caught.exception.code, _LOAD_FAILED)
                    self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))
                else:
                    self.assertIs(caught.exception, failure)
                    self.assertEqual((out.getvalue(), err.getvalue()), ("synthetic setup\n",) * 2)

    def test_both_cli_entry_points_sanitize_missing_and_unloadable_dependencies(self):
        for module, *command in _COMMANDS:
            for kind, message in (("missing", _LOAD_FAILED), ("loader", _LOAD_FAILED),
                                  ("native", _LOAD_FAILED), ("unknown", _UNKNOWN)):
                with self.subTest(module=module, kind=kind):
                    child = subprocess.run([sys.executable, "-B", "-c", _ENTRY,
                                            "cli", kind, module, *command],
                                           input=b"", capture_output=True, timeout=20)
                    self.assertEqual(child.returncode, 1)
                    self.assertEqual(child.stdout, b"")
                    self.assertEqual(child.stderr.decode("ascii").splitlines(), [message])

    def test_library_import_still_propagates_the_original_failure(self):
        for module, *_ in _COMMANDS:
            with self.subTest(module=module):
                child = subprocess.run([sys.executable, "-B", "-c", _ENTRY,
                                        "library", "loader", module],
                                       input=b"", capture_output=True, timeout=20)
                self.assertEqual((child.returncode, child.stdout, child.stderr), (0, b"", b""))

    def test_login_value_does_not_select_the_mcp_import_boundary(self):
        child = subprocess.run([sys.executable, "-B", "-c", _ENTRY, "unrelated", "missing",
                                "craft_app.account_launcher", "launch", "--login", "mcp", "portal"],
                               input=b"", capture_output=True, timeout=20)
        self.assertEqual(child.returncode, 1)
        self.assertEqual(child.stdout, b"")
        self.assertNotIn(_LOAD_FAILED.encode("ascii"), child.stderr)
