"""Check the local install approval and the fresh-root transaction."""

from contextlib import closing
import json
from pathlib import Path
import socket
import sys
from unittest.mock import Mock, patch

from craft_app import _local_install, installer, preview_starter
from craft_app._installer_packages import InstallationError
from craft_app._preview_inputs import BoundLocation, BoundPackages, InputChanged
from test_installer_preflight import WheelFixture


class LocalSetupTests(WheelFixture):
    def setUp(self):
        super().setUp()
        self.payload = self.wheel("craft-evidence")
        self.wheel("craft-evidence-shared")
        self.manifest.write_text(json.dumps(self.document), encoding="ascii")
        self.target = self.area / "fresh-local-folder"
        self.dialogs = Mock()
        self.dialogs.choose_parent.return_value = self.area
        self.dialogs.choose_install_parent.return_value = self.area
        self.dialogs.choose_name.return_value = self.target.name
        self.dialogs.confirm_install.return_value = True

    def run_setup(self):
        with closing(socket.socket()) as port:
            port.bind(("127.0.0.1", 0))
            self.dialogs.choose_port.return_value = str(port.getsockname()[1])
        executable = Path(sys.executable).absolute()
        _, manifest_digest, _ = preview_starter._approved_packages(self.wheelhouse, self.manifest)
        with patch.object(preview_starter, "desktop_dialogs", return_value=self.dialogs):
            return preview_starter.run_bound(str(executable), preview_starter._interpreter_digest(executable),
                                             str(self.wheelhouse), str(self.manifest), manifest_digest, install=True)

    def test_prepared_starter_opts_into_installation_separately(self):
        output = self.area / "local setup"
        shortcut = preview_starter.prepare(self.wheelhouse, self.manifest, output, install=True)
        self.assertEqual(shortcut.stem, "CRAFT Local Setup")
        script = (output / "local-setup-launch.py").read_text(encoding="utf-8")
        self.assertIn("install=True", script)
        self.assertFalse(self.target.exists())

    def test_cancel_before_writes_and_fail_closed_when_approved_wheel_changes(self):
        self.dialogs.confirm_install.return_value = False
        before = self.snapshot()
        self.assertEqual(self.run_setup(), 0)
        self.assertEqual(self.snapshot(), before)
        self.dialogs.installed.assert_not_called()

        def change_wheel(_confirmation):
            with self.payload.open("ab") as wheel:
                wheel.write(b"synthetic change")
            return True

        self.dialogs.confirm_install.side_effect = change_wheel
        self.assertEqual(self.run_setup(), 1)
        self.assertFalse(self.target.exists())
        self.assertIn("confirmed input", self.dialogs.error.call_args.args[0])
        self.assertNotIn(str(self.area), self.dialogs.error.call_args.args[0])

    def test_competing_target_is_never_adopted(self):
        def occupy(_confirmation):
            self.target.mkdir()
            (self.target / "unrelated").write_bytes(b"preserve")
            return True

        self.dialogs.confirm_install.side_effect = occupy
        self.assertEqual(self.run_setup(), 1)
        self.assertEqual({entry.name for entry in self.target.iterdir()}, {"unrelated"})
        self.assertEqual((self.target / "unrelated").read_bytes(), b"preserve")

    def test_setup_error_remains_visible_if_reference_is_unavailable(self):
        with patch.object(preview_starter, "uuid4", side_effect=OSError):
            status = preview_starter._install_failure(self.dialogs, "Check port", "Port unavailable.",
                                                      "Choose another port.")
        self.assertEqual(status, 1)
        self.assertIn("Choose another port.", self.dialogs.error.call_args.args[0])

    def test_real_installer_rejection_removes_only_new_failed_attempt(self):
        packages = BoundPackages(self.wheelhouse, self.manifest)
        location = BoundLocation(self.target)
        before = self.snapshot()
        with patch.object(installer, "provision", side_effect=InstallationError("synthetic failure")):
            with self.assertRaises(_local_install.LocalInstallFailed) as result:
                _local_install.install(location, packages, 8181, packages.verify)
        self.assertTrue(result.exception.clean)
        self.assertEqual(self.snapshot(), before)

    def test_refuses_to_clean_up_unexpected_data_in_failed_target(self):
        packages = BoundPackages(self.wheelhouse, self.manifest)
        location = BoundLocation(self.target)

        def fail_with_unexpected_data(*_args):
            (self.target / "unrelated").write_bytes(b"preserve")
            raise InstallationError("synthetic failure")

        with patch.object(installer, "provision", side_effect=fail_with_unexpected_data):
            with self.assertRaises(_local_install.LocalInstallFailed) as result:
                _local_install.install(location, packages, 8181, packages.verify)
        self.assertFalse(result.exception.clean)
        self.assertEqual((self.target / "unrelated").read_bytes(), b"preserve")

    def test_changed_commit_inputs_reject_the_candidate(self):
        packages = BoundPackages(self.wheelhouse, self.manifest)
        location = BoundLocation(self.target)
        verification = Mock(side_effect=(None, InputChanged("synthetic change")))
        before = self.snapshot()

        def candidate(root, state, args):
            return {"current": {"slot": "a" * 32}, "probe": True}

        with (patch.object(installer, "_candidate", candidate),
              patch.object(installer, "_start", return_value=Mock()),
              patch.object(installer, "_commit") as commit):
            with self.assertRaises(_local_install.LocalInstallFailed) as result:
                _local_install.install(location, packages, 8181, verification)
        commit.assert_not_called()
        self.assertTrue(result.exception.changed)
        self.assertTrue(result.exception.clean)
        self.assertEqual(self.snapshot(), before)
