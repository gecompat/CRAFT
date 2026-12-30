"""Check the local install approval and the fresh-root transaction."""

from contextlib import closing
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch

from craft_app import _local_install, _preview_desktop, installer, preview_starter
from craft_app._installer_packages import InstallationError
from craft_app._preview_inputs import BoundLocation, BoundPackages, InputChanged
from craft_app._windows_setup_acl import _private_dacl, private_directories
from test_installer_preflight import WheelFixture


class WindowsSetupOwnerTests(TestCase):
    def fake_desktop(self):
        window = Mock()
        actions = {}

        def remember(_parent, *, text, command):
            actions[text] = command
            return Mock()

        tk = SimpleNamespace(
            Tk=Mock(return_value=window), TclError=type("TclError", (Exception,), {}),
            filedialog=SimpleNamespace(askdirectory=Mock()),
            simpledialog=SimpleNamespace(askstring=Mock()),
            messagebox=SimpleNamespace(askokcancel=Mock(), showinfo=Mock()),
            ttk=SimpleNamespace(Frame=Mock(), Label=Mock(), Button=remember),
        )
        return tk, window, actions

    def test_waits_in_a_named_window_before_opening_the_owned_picker(self):
        tk, window, actions = self.fake_desktop()
        folder = Path("synthetic-parent")
        tk.filedialog.askdirectory.return_value = str(folder)

        def choose():
            window.title.assert_called_once_with("CRAFT local setup")
            window.withdraw.assert_not_called()
            tk.filedialog.askdirectory.assert_not_called()
            actions["Choose folder..."]()

        window.mainloop.side_effect = choose
        with patch.dict(sys.modules, {"tkinter": tk}), \
                patch.object(_preview_desktop, "windows_local_appdata", return_value=folder):
            self.assertEqual(_preview_desktop.WindowsDialogs(install=True).choose_install_parent(), folder)
        tk.filedialog.askdirectory.assert_called_once_with(
            title="Choose a private parent folder", parent=window, mustexist=True, initialdir=folder)
        window.quit.assert_called_once()
        window.destroy.assert_called_once()

    def test_cancel_or_close_owner_before_picker_leaves_setup_unstarted(self):
        for cancel in ("button", "window"):
            with self.subTest(cancel=cancel):
                tk, window, actions = self.fake_desktop()

                def cancel_setup():
                    if cancel == "button":
                        actions["Cancel"]()
                    else:
                        window.protocol.call_args.args[1]()

                window.mainloop.side_effect = cancel_setup
                with patch.dict(sys.modules, {"tkinter": tk}), \
                        patch.object(_preview_desktop, "windows_local_appdata", return_value=Path("synthetic-parent")):
                    self.assertIsNone(_preview_desktop.WindowsDialogs(install=True).choose_install_parent())
                tk.filedialog.askdirectory.assert_not_called()
                window.destroy.assert_called_once()

    def test_picker_cancel_and_owner_close_during_picker_stop_installation(self):
        for cancel in ("picker", "owner_with_result", "owner_with_error"):
            with self.subTest(cancel=cancel):
                tk, window, actions = self.fake_desktop()

                def finish_picker(**kwargs):
                    self.assertIs(kwargs["parent"], window)
                    if cancel == "picker":
                        return ""
                    window.protocol.call_args.args[1]()
                    if cancel == "owner_with_error":
                        raise tk.TclError("Synthetic owner was closed")
                    return "stale-synthetic-selection"

                tk.filedialog.askdirectory.side_effect = finish_picker
                window.mainloop.side_effect = lambda: actions["Choose folder..."]()
                dialogs = _preview_desktop.WindowsDialogs(install=True)
                with patch.dict(sys.modules, {"tkinter": tk}), \
                        patch.object(_preview_desktop, "windows_local_appdata", return_value=Path("synthetic-parent")), \
                        patch.object(preview_starter, "os", SimpleNamespace(name="nt")), \
                        patch.object(preview_starter, "desktop_dialogs", return_value=dialogs) as factory, \
                        patch.object(preview_starter, "_run_install", side_effect=AssertionError) as install, \
                        patch.object(preview_starter, "_approved_packages", side_effect=AssertionError) as packages:
                    self.assertEqual(preview_starter.run_bound("", "", "", "", "", install=True), 0)
                factory.assert_called_once_with(install=True)
                install.assert_not_called()
                packages.assert_not_called()
                tk.simpledialog.askstring.assert_not_called()
                window.destroy.assert_called_once()

    def test_name_port_and_confirmation_use_visible_owners_only_for_installation(self):
        tk, window, _ = self.fake_desktop()
        parent = Path("synthetic-parent")
        tk.simpledialog.askstring.return_value = "synthetic-selection"
        tk.messagebox.askokcancel.return_value = False
        with patch.dict(sys.modules, {"tkinter": tk}), \
                patch.object(_preview_desktop, "gethostname", return_value="synthetic-setup-host"):
            dialogs = _preview_desktop.WindowsDialogs(install=True)
            self.assertEqual(dialogs.choose_name(parent, install=True), "synthetic-selection")
            self.assertEqual(dialogs.choose_port(1234), "synthetic-selection")
            self.assertFalse(dialogs.confirm_install("Confirm synthetic plan"))
            dialogs.installed("Synthetic result")
        self.assertEqual(window.wait_visibility.call_count, 4)
        self.assertEqual(window.destroy.call_count, 4)
        window.withdraw.assert_not_called()
        name_prompt = tk.simpledialog.askstring.call_args_list[0].kwargs
        self.assertIn(str(parent), name_prompt["prompt"])
        self.assertIn("on this computer", name_prompt["prompt"])
        self.assertIn("synthetic-setup-host", name_prompt["prompt"])
        self.assertIn("after you confirm", name_prompt["prompt"])
        self.assertEqual(name_prompt["initialvalue"], "CRAFT")
        tk.messagebox.askokcancel.assert_called_once_with(
            title="CRAFT local setup", parent=window, message="Confirm synthetic plan", default="cancel")

        tk, window, _ = self.fake_desktop()
        with patch.dict(sys.modules, {"tkinter": tk}):
            _preview_desktop.WindowsDialogs().choose_name(parent)
        tk.simpledialog.askstring.assert_called_once()
        preview_prompt = tk.simpledialog.askstring.call_args.kwargs
        self.assertEqual(preview_prompt["title"], "CRAFT preview")
        self.assertIs(preview_prompt["parent"], window)
        self.assertIn(str(parent), preview_prompt["prompt"])
        self.assertIn("without creating", preview_prompt["prompt"])
        window.withdraw.assert_called_once()
        window.wait_visibility.assert_not_called()

    def test_owner_close_during_confirmation_cancels(self):
        tk, window, _ = self.fake_desktop()

        def finish_confirmation(**_options):
            window.protocol.call_args.args[1]()
            raise tk.TclError("Synthetic owner was closed")

        tk.messagebox.askokcancel.side_effect = finish_confirmation
        with patch.dict(sys.modules, {"tkinter": tk}):
            self.assertIsNone(_preview_desktop.WindowsDialogs(install=True).confirm_install("Synthetic plan"))
        window.destroy.assert_called_once()


class LinuxFolderPromptTests(TestCase):
    def test_setup_shows_selected_location_and_a_suggested_name(self):
        dialogs = object.__new__(_preview_desktop.LinuxDialogs)
        with patch.object(dialogs, "_entry", return_value="CRAFT") as entry, \
                patch.object(_preview_desktop, "gethostname", return_value="synthetic-setup-host"):
            self.assertEqual(dialogs.choose_name(Path("synthetic-parent"), install=True), "CRAFT")
        self.assertEqual(entry.call_args.args, (b"CRAFT local setup", b"New folder name", b"Use name", b"CRAFT"))
        prompt = entry.call_args.kwargs["description"].decode()
        self.assertIn("synthetic-parent", prompt)
        self.assertIn("on this computer", prompt)
        self.assertIn("synthetic-setup-host", prompt)
        self.assertIn("after you confirm", prompt)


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

    def test_removal_rechecks_protection_under_lock_before_journaling(self):
        packages = BoundPackages(self.wheelhouse, self.manifest)
        location = BoundLocation(self.target)
        original_execute = installer.execute
        original_protection = _local_install._check_protection
        reviewed = False

        def finish_review(args):
            nonlocal reviewed
            preview = original_execute(args)
            self.assertEqual(preview["status"], "preview")
            reviewed = True
            return preview

        def verify(*paths):
            if reviewed:
                raise _local_install.LocationProtectionError("synthetic protection loss")
            original_protection(*paths)

        with (patch.object(installer, "execute", side_effect=finish_review),
              patch.object(_local_install, "_check_protection", side_effect=verify),
              patch.object(installer, "provision", side_effect=InstallationError("synthetic failure"))):
            with self.assertRaises(_local_install.LocalInstallFailed) as result:
                _local_install.install(location, packages, 8181, packages.verify)
        self.assertTrue(reviewed)
        self.assertFalse(result.exception.clean)
        self.assertTrue(result.exception.protection)
        self.assertEqual({entry.name for entry in self.target.iterdir()},
                         {"control.lock", "server.lock", "installation.json"})

    def test_changed_commit_inputs_reject_the_candidate(self):
        packages = BoundPackages(self.wheelhouse, self.manifest)
        location = BoundLocation(self.target)
        verification = Mock(side_effect=(None, None, InputChanged("synthetic change")))
        before = self.snapshot()

        with (patch.object(installer, "provision", side_effect=self.provision_fixture),
              patch.object(installer, "_validate", side_effect=lambda root, record, *_: record),
              patch.object(installer, "_start", side_effect=self.start_fixture) as start,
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

    def start_fixture(self, root, record, probe, *, keep_config):
        self.assertTrue(probe and keep_config)
        installer._write(root / "worker.json", record["config"])
        return Mock()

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
            return len(probes) != 5 and private_directories(*paths)

        late_unlink = Mock(side_effect=AssertionError("unlink after the ACL check failed"))
        unlink_path = Path.unlink

        def watch_unlink(path, *args, **kwargs):
            if len(probes) >= 5:
                late_unlink(path)
            return unlink_path(path, *args, **kwargs)

        with (patch.object(_local_install, "private_directories", side_effect=verify),
              patch.object(installer, "provision", side_effect=self.provision_fixture),
              patch.object(installer, "_validate", side_effect=lambda root, record, *_: record),
              patch.object(installer, "_start", side_effect=self.start_fixture) as start,
              patch.object(installer, "_collect") as collect,
              patch.object(installer, "_uninstall") as uninstall,
              patch.object(installer.shutil, "rmtree") as remove_tree,
              patch.object(Path, "unlink", watch_unlink),
              patch.object(installer, "_commit") as commit):
            with self.assertRaises(_local_install.LocalInstallFailed) as result:
                _local_install.install(location, packages, 8181, packages.verify)
        self.assertEqual(probes, [(self.parent,)] + [(self.parent, self.target)] * 4)
        start.assert_called_once()
        for operation in (commit, collect, uninstall, remove_tree, late_unlink):
            operation.assert_not_called()
        self.assertTrue(result.exception.protection)
        self.assertFalse(result.exception.clean)
        self.assertTrue((self.target / "staging.json").is_file())
        self.assertTrue((self.target / "worker.json").is_file())

    def test_lost_ownership_stops_worker_and_preserves_every_entry(self):
        self.assert_preserved_on_binding_loss(displace_root=False)

    @skipUnless(os.name == "posix", "Replacing an open installation directory requires POSIX")
    def test_displaced_root_stops_worker_and_preserves_both_directories(self):
        self.assert_preserved_on_binding_loss(displace_root=True)

    def assert_preserved_on_binding_loss(self, *, displace_root):
        packages = BoundPackages(self.wheelhouse, self.manifest)
        location = BoundLocation(self.target)
        snapshots = []
        late_unlink = Mock(side_effect=AssertionError("unlink after the ownership check failed"))
        unlink_path = Path.unlink
        worker = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import sys; sys.stdin.buffer.read()"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

        def inspect_root():
            return {path.relative_to(self.area): path.read_bytes() if path.is_file() and
                    path.name not in {"control.lock", "server.lock"} else None for path in self.area.rglob("*")}

        def watch_unlink(path, *args, **kwargs):
            if snapshots:
                late_unlink(path)
            return unlink_path(path, *args, **kwargs)

        def lose_ownership(root, record, probe, *, keep_config):
            self.start_fixture(root, record, probe, keep_config=keep_config)
            if displace_root:
                root.rename(self.area / "displaced-installation")
                root.mkdir(mode=0o700)
                (root / "unrelated").write_bytes(b"preserve replacement directory")
            else:
                marker = root / "installation.json"
                changed = json.loads(marker.read_bytes())
                changed["craft"] = "f" * 32
                marker.write_text(json.dumps(changed), encoding="ascii")
            snapshots.append(inspect_root())
            return worker

        try:
            with (patch.object(installer, "provision", side_effect=self.provision_fixture),
                  patch.object(installer, "_validate", side_effect=lambda root, record, *_: record),
                  patch.object(installer, "_start", side_effect=lose_ownership),
                  patch.object(installer, "_collect") as collect,
                  patch.object(installer, "_uninstall") as uninstall,
                  patch.object(installer.shutil, "rmtree") as remove_tree,
                  patch.object(Path, "unlink", watch_unlink),
                  patch.object(installer, "_commit") as commit):
                with self.assertRaises(_local_install.LocalInstallFailed) as result:
                    _local_install.install(location, packages, 8181, packages.verify)
            for operation in (commit, collect, uninstall, remove_tree, late_unlink):
                operation.assert_not_called()
            self.assertTrue(result.exception.changed)
            self.assertFalse(result.exception.clean)
            self.assertEqual(worker.poll(), 0)
            self.assertEqual(inspect_root(), snapshots[0])
        finally:
            if worker.poll() is None:
                worker.kill()
                worker.wait(timeout=10)
            worker.stdin.close()
            worker.stdout.close()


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
