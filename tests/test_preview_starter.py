"""Verify the offline starter with synthetic packages and a loopback client."""

import builtins
from contextlib import ExitStack, closing, redirect_stderr
import ctypes
import ctypes.util
from hashlib import sha256
from http.client import HTTPConnection
from importlib.machinery import ModuleSpec
import importlib.util
from io import StringIO
import json
import os
from pathlib import Path
import runpy
import socket
import stat
import sys
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

from craft_shared import network

from craft_app import preview_starter as starter
from craft_app._installer_packages import InstallationError
from test_installer_preflight import WheelFixture


class StarterTests(WheelFixture):
    def setUp(self):
        super().setUp()
        self.payload = self.wheel("craft-evidence", headers="Requires-Dist: craft-evidence-shared\n")
        self.wheel("craft-evidence-shared")
        self.manifest.write_text(json.dumps(self.document), encoding="ascii")
        self.parent = self.area / "private-parent-marker"
        self.parent.mkdir(mode=0o700)
        self.target = self.parent / "private-new-marker"
        self.launcher = Path(sys.executable).absolute()
        self.arguments = (str(self.launcher), starter._interpreter_digest(self.launcher),
                          str(self.wheelhouse), str(self.manifest),
                          sha256(self.manifest.read_bytes()).hexdigest())
        self.dialog = Mock()
        self.dialog.choose_parent.return_value = self.parent
        self.dialog.choose_name.return_value = self.target.name

    def test_prepare_real_artifact_and_refuse_overwrite(self):
        output = self.area / ("preview package & [test]" if os.name == "nt" else "preview package & [test] %")
        artifact = starter.prepare(self.wheelhouse, self.manifest, output)
        self.assertEqual(artifact.name, "CRAFT Preview.lnk" if os.name == "nt" else "CRAFT Preview.desktop")
        self.assertEqual({p.name for p in output.iterdir()}, {artifact.name, "preview-launch.py"})
        script = (output / "preview-launch.py").read_text(encoding="utf-8")
        compile(script, "<preview starter>", "exec")
        self.assertIn(self.arguments[-1], script)
        self.assertNotIn(self.target.name, script)
        if os.name != "nt":
            desktop = artifact.read_text(encoding="utf-8")
            self.assertIn("Terminal=false\n", desktop)
            self.assertIn(starter._desktop_arg(str(output / "preview-launch.py")), desktop)
        before = self.snapshot()
        with self.assertRaises(InstallationError):
            starter.prepare(self.wheelhouse, self.manifest, output)
        self.assertEqual(self.snapshot(), before)

    def assert_early_failure(self, script, *, finder, desktop=True):
        load = builtins.__import__

        def import_without_craft(name, *args, **kwargs):
            self.assertNotIn(name.split(".")[0], ("craft_app", "craft_shared"))
            return load(name, *args, **kwargs)

        native = Mock()
        stderr = StringIO()
        with ExitStack() as stack:
            stack.enter_context(patch.object(importlib.util, "find_spec", side_effect=finder))
            stack.enter_context(patch.object(sys, "path", sys.path.copy()))
            stack.enter_context(redirect_stderr(stderr))
            stack.enter_context(patch.object(socket.socket, "bind", side_effect=AssertionError))
            if os.name == "nt":
                native.MessageBoxW.return_value = int(desktop)
                stack.enter_context(patch.object(ctypes, "WinDLL", return_value=native))
            else:
                native.gtk_init_check.return_value = int(desktop)
                native.gtk_message_dialog_new.return_value = 1
                stack.enter_context(patch.object(ctypes.util, "find_library", return_value="gtk"))
                stack.enter_context(patch.object(ctypes, "CDLL", return_value=native))
            stack.enter_context(patch.object(builtins, "__import__", side_effect=import_without_craft))
            with self.assertRaises(SystemExit) as result:
                runpy.run_path(str(script), run_name="__main__")
        self.assertEqual(result.exception.code, 1)
        self.assertEqual(stderr.getvalue(), "" if desktop else starter._REBUILD + "\n")
        if os.name == "nt":
            native.MessageBoxW.assert_called_once_with(None, starter._REBUILD, "CRAFT preview", 0x10)
        elif desktop:
            self.assertEqual(native.gtk_message_dialog_new.call_args.args[-1].value, starter._REBUILD.encode())
            native.gtk_window_set_title.assert_called_once_with(1, b"CRAFT preview")
            native.gtk_dialog_run.assert_called_once_with(1)
        else:
            native.gtk_message_dialog_new.assert_not_called()

    def test_prepared_starter_reports_missing_or_foreign_module_before_import(self):
        output = self.area / "preview package"
        starter.prepare(self.wheelhouse, self.manifest, output)
        foreign = self.area / "private-unapproved-module.py"
        foreign.write_text("raise AssertionError('foreign module imported')", encoding="ascii")
        original = importlib.util.find_spec
        for module, replacement, desktop in (
            ("craft_app", None, True),
            ("craft_shared", ModuleSpec("craft_shared", None, origin=str(foreign)), True),
            ("craft_shared", None, False),
        ):
            with self.subTest(module=module, desktop=desktop, foreign=replacement is not None):
                def find(name):
                    return replacement if name == module else original(name)

                self.assert_early_failure(output / "preview-launch.py", finder=find, desktop=desktop)

    def test_prepared_script_rejects_copy_and_redirected_parent_before_module_lookup(self):
        output = self.area / "preview package"
        starter.prepare(self.wheelhouse, self.manifest, output)
        script = output / "preview-launch.py"
        copy = self.area / "copied-preview-launch.py"
        copy.write_bytes(script.read_bytes())
        finder = Mock(side_effect=AssertionError)
        self.assert_early_failure(copy, finder=finder)

        lstat = Path.lstat

        def reparse(path, *args, **kwargs):
            info = lstat(path, *args, **kwargs)
            if path == output:
                return SimpleNamespace(st_mode=info.st_mode, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
            return info

        with patch.object(Path, "lstat", reparse):
            self.assert_early_failure(script, finder=finder)
        finder.assert_not_called()

    def test_cancellation_and_invalid_name_stop_before_listener(self):
        before = self.snapshot()
        for parent, name, expected in ((None, None, 0), (self.parent, None, 0),
                                       (self.parent, "../another", 1), (self.parent, "two\\parts", 1)):
            with self.subTest(name=name), patch.object(starter, "desktop_dialogs", return_value=self.dialog), \
                    patch.object(starter, "_serve", side_effect=AssertionError) as serve:
                self.dialog.reset_mock()
                self.dialog.choose_parent.return_value = parent
                self.dialog.choose_name.return_value = name
                self.assertEqual(starter.run_bound(*self.arguments), expected)
                self.assertEqual(self.dialog.choose_name.call_count, int(parent is not None))
                serve.assert_not_called()
        self.assertEqual(self.snapshot(), before)

    def test_changed_manifest_or_wheel_requires_fresh_preparation(self):
        approved = self.manifest.read_bytes()
        payload = self.payload.read_bytes()
        for path, content in ((self.manifest, approved), (self.payload, payload)):
            with self.subTest(manifest=path == self.manifest):
                path.write_bytes(content + b"\n")
                before = self.snapshot()
                with patch.object(starter, "desktop_dialogs", return_value=self.dialog), \
                        patch.object(starter, "_serve", side_effect=AssertionError) as serve:
                    self.assertEqual(starter.run_bound(*self.arguments), 1)
                    self.dialog.error.assert_called_with(starter._REBUILD)
                    serve.assert_not_called()
                self.assertEqual(self.snapshot(), before)
                path.write_bytes(content)

    def test_changed_interpreter_and_unavailable_browser_stop_before_listener(self):
        with patch.object(starter, "desktop_dialogs", return_value=self.dialog), \
                patch.object(starter, "_serve", side_effect=AssertionError) as serve:
            changed = (self.arguments[0], "0" * 64, *self.arguments[2:])
            self.assertEqual(starter.run_bound(*changed), 1)
            self.dialog.error.assert_called_with(starter._REBUILD)
            with patch.object(starter.webbrowser, "get", side_effect=starter.webbrowser.Error):
                self.assertEqual(starter.run_bound(*self.arguments), 1)
                self.dialog.error.assert_called_with(starter._BROWSER)
            serve.assert_not_called()

    def test_real_loopback_preview_for_unused_and_occupied_locations(self):
        for exists in (False, True):
            with self.subTest(exists=exists):
                if exists:
                    self.target.mkdir()
                    (self.target / "incomplete.txt").write_text("unchanged", encoding="ascii")
                before = self.snapshot()
                report = {}
                finished = Event()
                with socket.socket() as available:
                    network.configure_socket(available)
                    available.bind(("127.0.0.1", 0))
                    proposed = available.getsockname()[1]

                def check_preview(url):
                    address = urlsplit(url)
                    report["endpoint"] = (address.hostname, address.port)
                    origin = address.scheme + "://" + address.netloc
                    for body in (f"port={proposed}", "action=stop"):
                        with closing(HTTPConnection(address.hostname, address.port, timeout=3)) as connection:
                            connection.request("POST", address.path, body, {
                                "Origin": origin, "Content-Type": "application/x-www-form-urlencoded",
                            })
                            response = connection.getresponse()
                            report[body] = (response.status, response.read().decode())
                    finished.set()
                    return True

                with patch.object(starter, "desktop_dialogs", return_value=self.dialog), \
                        patch.object(starter.webbrowser, "get", return_value=Mock(open=check_preview)):
                    self.assertEqual(starter.run_bound(*self.arguments), 0)
                self.assertTrue(finished.wait(3))
                status, page = report[f"port={proposed}"]
                self.assertEqual(status, 200)
                self.assertIn("Passed. Release example, 2 wheels.", page)
                self.assertIn("Blocked. Choose an unused" if exists else "Checked. The target was unused", page)
                self.assertNotIn(str(self.parent), page)
                self.assertNotIn(self.target.name, page)
                self.assertIn("Preview closed", report["action=stop"][1])
                with socket.socket() as rebound:
                    network.configure_socket(rebound)
                    rebound.bind(report["endpoint"])
                    rebound.listen(1)
                self.assertEqual(self.snapshot(), before)
