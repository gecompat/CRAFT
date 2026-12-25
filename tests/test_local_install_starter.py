"""Check the local install approval and the fresh-root transaction."""

from contextlib import closing
import json
import os
from pathlib import Path
import socket
import sys
from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch

from craft_app import _local_install, installer, preview_starter
from craft_app._installer_packages import InstallationError
from craft_app._preview_inputs import BoundLocation, BoundPackages, InputChanged
from craft_app._windows_setup_acl import _private_dacl, private_directories
from test_installer_preflight import WheelFixture


def create_windows_fixture(path, *, other_users=False):
    """Set an explicit initial DACL on a new synthetic directory."""
    import ctypes as c
    from ctypes import wintypes as w

    class Attributes(c.Structure):
        _fields_ = [("size", w.DWORD), ("descriptor", c.c_void_p), ("inherit", w.BOOL)]

    advapi = c.WinDLL("advapi32", use_last_error=True)
    kernel = c.WinDLL("kernel32", use_last_error=True)
    to_descriptor = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
    to_descriptor.argtypes = [w.LPCWSTR, w.DWORD, c.POINTER(c.c_void_p), c.c_void_p]
    create = kernel.CreateDirectoryW
    create.argtypes = [w.LPCWSTR, c.POINTER(Attributes)]
    free = kernel.LocalFree
    free.argtypes = [c.c_void_p]
    free.restype = c.c_void_p
    sddl = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    if other_users:
        sddl += "(A;OICI;FR;;;WD)"
    descriptor = c.c_void_p()
    if not to_descriptor(sddl, 1, c.byref(descriptor), None):
        raise RuntimeError("Synthetic ACL preparation failed")
    try:
        attributes = Attributes(c.sizeof(Attributes), descriptor, False)
        if not create(str(path), c.byref(attributes)):
            raise RuntimeError("Synthetic directory creation failed")
    finally:
        free(descriptor)


class LocalSetupTests(WheelFixture):
    def setUp(self):
        super().setUp()
        self.payload = self.wheel("craft-evidence")
        self.wheel("craft-evidence-shared")
        self.manifest.write_text(json.dumps(self.document) + "\n ", encoding="ascii")
        self.parent = self.area
        if os.name == "nt":
            self.parent = self.area / "private-parent"
            create_windows_fixture(self.parent)
            scope = patch.object(_local_install, "windows_local_appdata", return_value=self.area)
            self.addCleanup(scope.stop)
            scope.start()
        self.target = self.parent / "fresh-local-folder"
        self.dialogs = Mock()
        self.dialogs.choose_parent.return_value = self.parent
        self.dialogs.choose_install_parent.return_value = self.parent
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
        verification = Mock(side_effect=(None, None, InputChanged("synthetic change")))
        before = self.snapshot()

        with (patch.object(installer, "provision", side_effect=self.provision_fixture),
              patch.object(installer, "_validate", side_effect=lambda root, record, *_: record),
              patch.object(installer, "_start", return_value=Mock()) as start,
              patch.object(installer, "_commit") as commit):
            with self.assertRaises(_local_install.LocalInstallFailed) as result:
                _local_install.install(location, packages, 8181, verification)
        commit.assert_not_called()
        start.assert_called_once()
        self.assertTrue(result.exception.changed)
        self.assertTrue(result.exception.clean)
        self.assertEqual(self.snapshot(), before)

    def provision_fixture(self, slot, wheelhouse, manifest_bytes):
        self.assertEqual(wheelhouse, self.wheelhouse)
        self.assertEqual(manifest_bytes, self.manifest.read_bytes())
        (slot / "env").mkdir()
        return {"manifest": json.loads(manifest_bytes), "versions": {}}

    def test_candidate_with_another_port_or_manifest_never_starts(self):
        for mismatch in ("port", "manifest"):
            with self.subTest(mismatch=mismatch):
                packages = BoundPackages(self.wheelhouse, self.manifest)
                location = BoundLocation(self.target)
                before = self.snapshot()

                def provision(slot, wheelhouse, manifest_bytes):
                    receipt = self.provision_fixture(slot, wheelhouse, manifest_bytes)
                    if mismatch == "manifest":
                        receipt["manifest"]["release"] = "different-release"
                    return receipt

                def validate(root, record, *_):
                    if mismatch == "port":
                        record["config"]["services"][0]["port"] = 8182
                    return record

                with (patch.object(installer, "provision", side_effect=provision),
                      patch.object(installer, "_validate", side_effect=validate),
                      patch.object(installer, "_start") as start):
                    with self.assertRaises(_local_install.LocalInstallFailed) as result:
                        _local_install.install(location, packages, 8181, packages.verify)
                start.assert_not_called()
                self.assertTrue(result.exception.changed)
                self.assertTrue(result.exception.clean)
                self.assertEqual(self.snapshot(), before)

    def test_manifest_byte_change_after_provisioning_never_starts(self):
        packages = BoundPackages(self.wheelhouse, self.manifest)
        location = BoundLocation(self.target)

        def provision(slot, wheelhouse, manifest_bytes):
            receipt = self.provision_fixture(slot, wheelhouse, manifest_bytes)
            self.manifest.write_bytes(manifest_bytes + b"\n")
            return receipt

        with (patch.object(installer, "provision", side_effect=provision),
              patch.object(installer, "_validate", side_effect=lambda root, record, *_: record),
              patch.object(installer, "_start") as start):
            with self.assertRaises(_local_install.LocalInstallFailed) as result:
                _local_install.install(location, packages, 8181, packages.verify)
        start.assert_not_called()
        self.assertTrue(result.exception.changed)
        self.assertTrue(result.exception.clean)
        self.assertFalse(self.target.exists())

    @skipUnless(os.name == "nt", "Windows ACL checks require native Windows")
    def test_native_acl_blocks_parent_with_an_additional_reader(self):
        shared = self.area / "not-private"
        create_windows_fixture(shared, other_users=True)
        self.assertTrue(private_directories(self.parent))
        self.assertFalse(private_directories(shared))
        self.dialogs.choose_install_parent.return_value = shared
        self.assertEqual(self.run_setup(), 1)
        self.dialogs.confirm_install.assert_not_called()
        self.assertFalse((shared / self.target.name).exists())
        self.assertIn("private access rules", self.dialogs.error.call_args.args[0])
        self.assertNotIn(str(shared), self.dialogs.error.call_args.args[0])

    @skipUnless(os.name == "nt", "Windows ACL checks require native Windows")
    def test_target_acl_is_rechecked_before_portal_start_and_commit(self):
        packages = BoundPackages(self.wheelhouse, self.manifest)
        location = BoundLocation(self.target)
        probes = []

        def verify(*paths):
            probes.append(paths)
            # Reject the final inspection after the candidate's worker is ready.
            return len(probes) < 5 and private_directories(*paths)

        with (patch.object(_local_install, "private_directories", side_effect=verify),
              patch.object(installer, "provision", side_effect=self.provision_fixture),
              patch.object(installer, "_validate", side_effect=lambda root, record, *_: record),
              patch.object(installer, "_start", return_value=Mock()) as start,
              patch.object(installer, "_commit") as commit):
            with self.assertRaises(_local_install.LocalInstallFailed) as result:
                _local_install.install(location, packages, 8181, packages.verify)
        self.assertEqual(probes, [(self.parent,)] + [(self.parent, self.target)] * 4)
        start.assert_called_once()
        commit.assert_not_called()
        self.assertTrue(result.exception.protection)
        self.assertTrue(result.exception.clean)


class WindowsAclPolicyTests(TestCase):
    def test_rejects_unscoped_or_missing_access_rules(self):
        owner = "fixture-account"
        proper = f"O:{owner}D:AI(A;OICIID;FA;;;{owner})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        self.assertTrue(_private_dacl(proper, owner))
        self.assertTrue(_private_dacl(f"O:{owner}D:P(A;OICI;FA;;;OW)", owner))
        for acl in (proper + "(A;OICI;FR;;;WD)", proper.replace(f"O:{owner}", "O:BA"),
                    f"O:{owner}D:", f"O:{owner}D:NO_ACCESS_CONTROL", f"O:{owner}D:(A;OICIIO;FA;;;OW)",
                    f"O:{owner}D:(A;OICINP;FA;;;OW)", f"O:{owner}D:(D;OICI;FA;;;OW)"):
            with self.subTest(acl=acl):
                self.assertFalse(_private_dacl(acl, owner))
