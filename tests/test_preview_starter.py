"""Verify the offline starter with synthetic packages and a loopback client."""

from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
import sys
from threading import Event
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
