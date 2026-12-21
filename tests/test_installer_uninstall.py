"""Exercise native uninstallation with isolated, synthetic install roots."""

from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from craft_app import installer
from craft_app import _installer_uninstall as uninstall


class UninstallTests(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory(prefix=f"craft-uninstall-{uuid4().hex}-")
        self.addCleanup(area.cleanup)
        self.area = Path(area.name).resolve()
        self.root = self.area / "installation"
        self.config = self.area / "config.json"
        installer._write(self.config, {"schema": 1, "services": [
            {"name": "portal", "bind": "127.0.0.1", "port": 8841}]})
        self.shared = self.area / "outside"
        self.shared.mkdir()
        self.outside = self.shared / "operator-model.bin"
        self.outside.write_bytes(b"operator data")

    def _fixture(self, action="install", link=False, real_venv=False, fail_start=False):
        def provision(slot, *_):
            env = slot / "env"
            if real_venv:
                subprocess.run([sys.executable, "-I", "-B", "-m", "venv", "--without-pip", str(env)],
                               check=True, capture_output=True, timeout=30)
            else:
                env.mkdir()
            nested = env / "packages"
            nested.mkdir()
            (nested / "artifact.bin").write_bytes(b"installed code")
            if real_venv:
                (nested / "craft_uninstall_fixture.py").write_text("ACTIVE = True\n", encoding="ascii")
            if link:
                (env / "interpreter").symlink_to(self.outside)
            return {"manifest": {"release": "synthetic", "commits": {}}, "versions": {}}

        args = Namespace(action=action, root=self.root, wheelhouse=self.area, manifest=self.config,
                         config=self.config, probe=True, confirm_proxy=False)
        with patch.object(installer, "provision", side_effect=provision), \
                patch.object(installer, "inspect_config", side_effect=lambda slot, config, *args: config), \
                patch.object(installer, "_start", return_value=None,
                             side_effect=installer.InstallationError("Synthetic startup failure") if fail_start else None):
            result = installer.execute(args)
        self.assertEqual(result["release"], "synthetic")
        slot = installer._state(self.root)["current"]["slot"]
        return self.root / ("slot-" + slot)

    def _run(self, action="uninstall", **kwargs):
        defaults = {"all": False, "component": [], "data": [], "confirm": None,
                    "confirm_exclusive_use": False, "resume": False}
        return installer.execute(Namespace(action=action, root=self.root, **(defaults | kwargs)))

    def _preview(self, **selection):
        preview = self._run(**selection)
        self.assertEqual(preview["status"], "preview", preview)
        return preview["confirmation"]

    def _apply(self, confirmation, **selection):
        return self._run(confirm=confirmation, confirm_exclusive_use=True, **selection)

    def _cli(self, *args):
        return subprocess.run([sys.executable, "-B", "-m", "craft_app.installer", *args,
                               "--root", str(self.root)], text=True, capture_output=True, timeout=30)

    def test_cli_fully_removes_current_previous_and_bootstrap_metadata(self):
        first = self._fixture()
        second = self._fixture("update")
        installer._write(self.root / "reply.json", {"craft": installer.read(
            self.root / "installation.json")["craft"], "id": uuid4().hex})
        inventory = self._cli("scan-remnants")
        self.assertEqual(inventory.returncode, 0, inventory.stderr)
        self.assertEqual({row.get("target") for row in json.loads(inventory.stdout)["resources"]
                          if row["status"] == "owned"}, {first.name, second.name, None})
        preview = self._cli("uninstall", "--all")
        self.assertEqual(preview.returncode, 0, preview.stderr)
        confirmation = json.loads(preview.stdout)["confirmation"]
        rejected = self._cli("uninstall", "--all", "--confirm", confirmation)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertTrue(first.exists())
        result = self._cli("uninstall", "--all", "--confirm", confirmation, "--confirm-exclusive-use")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "removed")
        self.assertEqual(self._run(action="scan-remnants")["status"], "absent")
        self.assertEqual(self._run(all=True)["status"], "absent")
        self.assertEqual(set(self.area.iterdir()), {self.config, self.shared})
        self.assertEqual(self.outside.read_bytes(), b"operator data")

    def test_component_leaves_unknown_data_and_blocks_full_removal(self):
        self._fixture()
        retained = self.root / "operator-data.bin"
        retained.write_bytes(b"operator data")
        self.assertEqual(self._run(all=True)["status"], "blocked")
        selection = {"component": ["portal"]}
        result = self._apply(self._preview(**selection), **selection)
        self.assertEqual(result["status"], "component-removed")
        self.assertEqual(retained.read_bytes(), b"operator data")
        self.assertEqual({path.name for path in self.root.iterdir()}, {*uninstall.FINAL, retained.name})
        self.assertEqual(self._run(all=True)["status"], "blocked")

    def test_external_services_and_data_have_no_removal_adapter(self):
        slot = self._fixture()
        result = self._run(component=["portal", "ollama", "qdrant"], data=["models", "collections"])
        self.assertEqual(result["status"], "blocked")
        components = {item["component"]: item for item in result["resources"]}
        for component, dataset in (("ollama", "models"), ("qdrant", "collections")):
            self.assertEqual(components[component]["ownership"], "outside-installer")
            self.assertEqual(components[component]["data"][dataset], "requested-but-protected")
            self.assertTrue(components[component]["consumers"])
        rejected = self._apply("unconfirmed", all=True, data=["application-data"])
        self.assertEqual(rejected["status"], "blocked")
        standalone = self._run(data=["models"])
        self.assertEqual(standalone["status"], "blocked")
        self.assertEqual(next(row for row in standalone["resources"] if row["component"] == "models")
                         ["data"]["models"], "requested-but-protected")
        self.assertTrue(slot.exists())
        self.assertEqual(self.outside.read_bytes(), b"operator data")

    def test_connection_and_model_attachments_remain_outside_the_root(self):
        self._fixture()
        with patch.dict(os.environ, {"CRAFT_MODEL": str(self.shared), "CRAFT_KNOWLEDGE_DB": str(self.outside)}):
            result = self._apply(self._preview(all=True), all=True)
        self.assertEqual(result["status"], "removed")
        self.assertEqual(self.outside.read_bytes(), b"operator data")

    def test_used_virtual_environment_retains_its_sealed_inventory(self):
        slot = self._fixture(real_venv=True)
        runtime = installer.interpreter(slot)
        package = slot / "env" / "packages"
        subprocess.run([str(runtime), "-I", "-B", "-c",
                        "import sys; sys.path.insert(0, sys.argv[1]); import craft_uninstall_fixture; "
                        "assert craft_uninstall_fixture.ACTIVE", str(package)],
                       check=True, capture_output=True, timeout=30)
        self.assertFalse((package / "__pycache__").exists())
        self.assertEqual(self._apply(self._preview(all=True), all=True)["status"], "removed")

    def test_failed_update_leaves_original_generation_removable(self):
        original = self._fixture()
        before = {entry.name for entry in self.root.iterdir()}
        with self.assertRaisesRegex(installer.InstallationError, "Synthetic startup failure"):
            self._fixture("update", fail_start=True)
        self.assertEqual({entry.name for entry in self.root.iterdir()}, before)
        self.assertTrue(original.exists())
        self.assertEqual(self._apply(self._preview(all=True), all=True)["status"], "removed")

    def test_changed_leaf_invalidates_confirmation(self):
        slot = self._fixture()
        confirmation = self._preview(all=True)
        file = slot / "env" / "packages" / "artifact.bin"
        file.write_bytes(b"changed code")
        self.assertEqual(self._apply(confirmation, all=True)["status"], "blocked")
        self.assertEqual(file.read_bytes(), b"changed code")
        self.assertFalse((self.root / uninstall.JOURNAL).exists())

    def test_busy_supervisor_and_controller_leave_no_journal(self):
        slot = self._fixture()
        confirmation = self._preview(all=True)
        for filename in uninstall.LOCKS:
            with self.subTest(filename=filename), installer._lock(self.root / filename):
                with self.assertRaises(installer.Busy):
                    self._apply(confirmation, all=True)
                self.assertFalse((self.root / uninstall.JOURNAL).exists())
                self.assertTrue(slot.exists())

    def test_interrupted_removal_reconciles_absent_files_and_resumes(self):
        self._fixture()
        confirmation = self._preview(all=True)
        remove = uninstall._delete
        removed = []

        def deny_second(root, path, *args):
            if removed:
                raise PermissionError("fixture access denied")
            remove(root, path, *args)
            removed.append(path)

        with patch.object(uninstall, "_delete", side_effect=deny_second):
            with self.assertRaises(PermissionError):
                self._apply(confirmation, all=True)
        self.assertFalse(removed[0].exists())
        self.assertEqual(self._run(action="scan-remnants")["status"], "removal-pending")
        with self.assertRaisesRegex(installer.InstallationError, "pending"):
            installer.execute(Namespace(action="status", root=self.root))
        resumed = self._run(resume=True, confirm_exclusive_use=True)
        self.assertEqual(resumed["status"], "removed")
        self.assertEqual(set(self.area.iterdir()), {self.config, self.shared})

    def test_interruption_after_removing_first_lock_resumes_finalization(self):
        self._fixture()
        confirmation = self._preview(all=True)
        remove = uninstall._delete

        def deny_server_lock(root, path, *args):
            if path.name == "server.lock":
                raise PermissionError("fixture access denied")
            remove(root, path, *args)

        with patch.object(uninstall, "_delete", side_effect=deny_server_lock):
            with self.assertRaises(PermissionError):
                self._apply(confirmation, all=True)
        self.assertEqual({path.name for path in self.root.iterdir()},
                         {"installation.json", "server.lock", uninstall.JOURNAL})
        resumed = self._run(resume=True, confirm_exclusive_use=True)
        self.assertEqual(resumed["status"], "removed")
        self.assertFalse(self.root.exists())

    def test_legacy_or_unidentified_root_has_no_permission_to_remove(self):
        self.root.mkdir(mode=0o700)
        lookalike = self.root / ("slot-" + uuid4().hex)
        lookalike.mkdir()
        self.assertEqual(self._run(action="scan-remnants")["status"], "inventory")
        installer._write(self.root / "installation.json", {"craft": uuid4().hex})
        self.assertEqual(self._run(all=True)["status"], "blocked")
        self.assertTrue(lookalike.exists())

    def test_vanished_installation_configuration_still_allows_inventory(self):
        slot = self._fixture()
        (self.root / "state.json").unlink()
        found = self._run(action="scan-remnants")
        self.assertTrue(any(row["status"] == "owned" and row.get("target") == slot.name
                            for row in found["resources"]))
        self.assertEqual(self._run(all=True)["status"], "blocked")

    def test_hard_link_drift_preserves_both_names(self):
        slot = self._fixture()
        file = slot / "env" / "packages" / "artifact.bin"
        consumer = self.shared / "consumer"
        confirmation = self._preview(all=True)
        os.link(file, consumer)
        self.assertEqual(self._apply(confirmation, all=True)["status"], "blocked")
        self.assertEqual(consumer.read_bytes(), b"installed code")
        self.assertEqual(file.read_bytes(), b"installed code")

    def test_sealed_link_is_unlinked_without_traversal(self):
        try:
            self._fixture(link=True)
        except OSError as exc:
            if os.name == "nt" and exc.winerror == 1314:
                self.skipTest("Windows process does not have permission to create file symlinks")
            raise
        result = self._apply(self._preview(all=True), all=True)
        self.assertEqual(result["status"], "removed")
        self.assertEqual(self.outside.read_bytes(), b"operator data")

    def test_new_redirected_directory_is_never_followed(self):
        slot = self._fixture()
        confirmation = self._preview(all=True)
        directory = slot / "env" / "redirect"
        if os.name == "nt":
            result = subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(directory), str(self.shared)],
                                    capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.addCleanup(directory.rmdir)
        else:
            directory.symlink_to(self.shared, target_is_directory=True)
        self.assertEqual(self._apply(confirmation, all=True)["status"], "blocked")
        self.assertEqual(self.outside.read_bytes(), b"operator data")

    def test_invalid_cli_usage_has_no_effect(self):
        self._fixture()
        output, error = StringIO(), StringIO()
        with patch.object(sys, "argv", ["installer", "uninstall", "--root", str(self.root)]), \
                redirect_stdout(output), redirect_stderr(error):
            self.assertEqual(installer.main(), 1)
        self.assertFalse(output.getvalue())
        self.assertIn("Choose --all", error.getvalue())
        self.assertFalse((self.root / uninstall.JOURNAL).exists())
