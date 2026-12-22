"""Regression checks for the optional container CLI's removal boundary."""

import contextlib
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from craft_app import container_service as cli


class Runtime:
    kind = "docker"

    def __init__(self):
        self.store = "synthetic-store"
        self.rows = []
        self.disks = {}
        self.mutations = []
        self.lose_reply = False

    def binding(self):
        return self.store

    def containers(self):
        return self.rows

    def volumes(self, claim=None):
        return [name for name, row in self.disks.items() if not claim or row["labels"].get(cli.CLAIM) == claim]

    def volume(self, name):
        return self.disks[name]

    def image(self, _):
        return {"id": "sha256:" + "1" * 64, "volumes": None}

    def call(self, *args):
        self.mutations.append(args[:2])
        if args[:2] == ("volume", "create"):
            name = args[-1]
            self.disks[name] = {"name": name, "labels": {cli.CLAIM: name.removesuffix("-data")},
                                "driver": "local", "options": None, "path": "/synthetic/" + name,
                                "created": "synthetic-creation"}
            return name
        if args[0] == "create":
            name = args[args.index("--name") + 1]
            options = dict(field.split("=", 1) for field in args[args.index("--mount") + 1].split(",")
                           if "=" in field)
            source = options["source"]
            storage = options["type"]
            mount = {"Type": storage, "Destination": options["target"], "Source": source}
            if storage == "volume":
                mount["Name"] = source
                mount["Source"] = self.disks[source]["path"]
            row = {"id": "2" * 64, "name": name, "image": args[-1], "state": "created",
                   "mounts": [mount], "labels": {cli.CLAIM: name}}
            self.rows.append(row)
            return row["id"]
        if args[:2] == ("container", "rm"):
            self.rows = [row for row in self.rows if row["id"] != args[-1]]
            if self.lose_reply:
                self.lose_reply = False
                raise cli.InstallationError("Synthetic lost acknowledgement.")
            return ""
        if args[:2] == ("volume", "rm"):
            del self.disks[args[-1]]
            return ""
        raise AssertionError(args[:2])


class Removal(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="craft-optional-test-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "instance"
        self.runtime = Runtime()
        replacement = patch.object(cli, "Engine", return_value=self.runtime)
        self.engine = replacement.start()
        self.addCleanup(replacement.stop)

    def run_cli(self, action, *options, status=0):
        with contextlib.redirect_stdout(StringIO()) as stdout:
            result = cli.main([action, "--root", str(self.root), *options])
        value = json.loads(stdout.getvalue())
        self.assertEqual(result, status, value)
        return value

    def create(self, storage="volume", *options):
        result = self.run_cli("create", "--mode", "MANAGED", "--service", "qdrant", "--engine", "docker",
                              "--image", "synthetic:test", "--storage", storage, *options)
        return result["instance"]

    def preview(self, *scope):
        return self.run_cli("remove", *scope)["confirmation"]

    def confirm(self, token, *scope, status=0):
        return self.run_cli("remove", *scope, "--confirm", token, "--confirm-exclusive-use", status=status)

    def test_protected_modes_only_remove_local_declaration(self):
        for mode in cli.PROTECTED:
            with self.subTest(mode=mode):
                self.run_cli("create", "--mode", mode, "--service", "ollama")
                self.run_cli("scan")
                self.run_cli("remove", "--data", status=1)
                self.assertEqual(self.confirm(self.preview("--service"), "--service")["status"], "removed")
                self.assertFalse(self.root.exists())
        self.engine.assert_not_called()

    def test_removal_requires_confirmation_and_rechecks_consumer_and_context(self):
        name = self.create()
        scope = ("--service", "--data")
        token = self.preview(*scope)
        self.run_cli("remove", *scope, "--confirm", token, status=1)
        volume = self.runtime.disks[name + "-data"]
        self.runtime.rows.append({"id": "3" * 64, "name": "synthetic-consumer", "labels": {},
                                  "mounts": [{"Type": "volume", "Name": volume["name"], "Source": volume["path"]}]})
        self.confirm(token, *scope, status=1)
        self.assertEqual(self.run_cli("scan")["other_consumers"], 1)
        self.runtime.rows.pop()
        self.runtime.store = "other-synthetic-store"
        self.confirm(token, *scope, status=1)
        self.assertEqual(self.runtime.mutations, [("volume", "create"), ("create", "--pull=never")])

    def test_replaced_and_protected_resources_are_never_removed(self):
        name = self.create()
        scope = ("--service", "--data")
        token = self.preview(*scope)
        self.runtime.rows[0]["id"] = "9" * 64
        self.confirm(token, *scope, status=1)
        self.runtime.rows[0]["id"] = "2" * 64
        self.runtime.disks[name + "-data"]["labels"][cli.PROTECT] = "synthetic"
        self.confirm(token, *scope, status=1)
        self.assertFalse(self.run_cli("scan", status=1)["complete"])
        self.assertEqual(len(self.runtime.rows), 1)
        self.assertEqual(len(self.runtime.disks), 1)

    def test_lost_reply_resumes_exact_selection_and_never_repeats_remove(self):
        self.create()
        scope = ("--service", "--data")
        token = self.preview(*scope)
        self.runtime.lose_reply = True
        self.confirm(token, *scope, status=1)
        self.assertTrue(self.run_cli("scan")["pending"])
        self.run_cli("remove", "--resume", "--data", "--confirm-exclusive-use", status=1)
        result = self.run_cli("remove", "--resume", "--confirm-exclusive-use")
        self.assertEqual(result["status"], "removed")
        self.assertFalse(self.root.exists())
        self.run_cli("remove", "--resume", "--confirm-exclusive-use", status=1)
        self.assertEqual(self.runtime.mutations.count(("container", "rm")), 1)
        self.assertEqual(self.runtime.mutations.count(("volume", "rm")), 1)

    def test_bind_replacement_and_an_unverified_remnant_block_removal(self):
        self.create("bind")
        scope = ("--service", "--data")
        token = self.preview(*scope)
        data = self.root / "data"
        original = self.root.parent / "original"
        data.rename(original)
        data.mkdir()
        self.confirm(token, *scope, status=1)
        data.rmdir()
        original.rename(data)
        (self.root / "unknown").touch()
        self.assertFalse(self.run_cli("scan", status=1)["complete"])
        self.confirm(token, *scope, status=1)
        self.assertTrue(data.exists())
        self.assertEqual(len(self.runtime.rows), 1)

    def test_bind_partial_removal_resumes_only_the_confirmed_files(self):
        self.create("bind")
        data = self.root / "data"
        (data / "first").write_text("synthetic")
        (data / "second").write_text("synthetic")
        protected = data / ".craft-protected"
        protected.touch()
        scope = ("--service", "--data")
        self.run_cli("remove", *scope, status=1)
        protected.unlink()
        token = self.preview(*scope)
        delete = cli._delete

        def interrupt_after_delete(root, path, *args):
            delete(root, path, *args)
            if path.parent == data:
                raise KeyboardInterrupt

        with patch.object(cli, "_delete", side_effect=interrupt_after_delete):
            with contextlib.redirect_stdout(StringIO()):
                self.assertEqual(cli.main(["remove", "--root", str(self.root), *scope,
                                           "--confirm", token, "--confirm-exclusive-use"]), 130)
        self.assertEqual(len(list(data.iterdir())), 1)
        unexpected = data / "unexpected"
        unexpected.touch()
        self.run_cli("remove", "--resume", "--confirm-exclusive-use", status=1)
        self.assertTrue(unexpected.exists())
        unexpected.unlink()
        self.assertEqual(self.run_cli("remove", "--resume", "--confirm-exclusive-use")["status"], "removed")

    def test_finalization_resumes_after_control_lock_was_removed(self):
        self.run_cli("create", "--mode", "DISABLED", "--service", "qdrant")
        token = self.preview("--service")
        delete = cli._delete

        def interrupt_before_receipt(root, path, *args):
            if path.name == cli.RECEIPT:
                raise PermissionError
            delete(root, path, *args)

        with patch.object(cli, "_delete", side_effect=interrupt_before_receipt):
            self.confirm(token, "--service", status=1)
        self.assertFalse((self.root / cli.LOCK).exists())
        self.run_cli("start", status=1)
        self.assertEqual(self.run_cli("remove", "--resume", "--confirm-exclusive-use")["status"], "removed")
        self.engine.assert_not_called()

    def test_restores_only_the_unchanged_setting_then_resumes_after_resolution(self):
        profile = self.root.parent / cli.PROFILE
        before = {"schema": 1, "qdrant": {"mode": "EXISTING", "port": 6333},
                  "ollama": {"mode": "DISABLED", "port": 0}}
        profile.write_text(json.dumps(before))
        self.create("volume", "--publish-loopback", "16333", "--configure-connection")
        changed = json.loads(profile.read_text())
        changed["qdrant"]["port"] = 26333
        profile.write_text(json.dumps(changed))
        scope = ("--service", "--data", "--restore-settings")
        result = self.confirm(self.preview(*scope), *scope, status=1)
        self.assertEqual(result["settings"], {"mode": "restored", "port": "conflict"})
        self.assertEqual(json.loads(profile.read_text())["qdrant"], {"mode": "EXISTING", "port": 26333})
        changed["qdrant"] = {"mode": "EXISTING", "port": 6333}
        profile.write_text(json.dumps(changed))
        result = self.run_cli("remove", "--resume", "--confirm-exclusive-use")
        self.assertEqual(result["status"], "removed")
        self.assertEqual(json.loads(profile.read_text()), before)

    def test_missing_receipt_and_unavailable_runtime_are_incomplete(self):
        name = self.create()
        self.runtime.store = "unavailable"
        self.assertFalse(self.run_cli("scan", status=1)["complete"])
        (self.root / cli.RECEIPT).unlink()
        result = self.run_cli("scan", "--engine", "docker", "--instance", name, status=1)
        self.assertEqual(result["unverified_matches"], {"containers": 1, "volumes": 1})
        self.run_cli("remove", "--service", "--data", status=1)
        self.assertEqual(len(self.runtime.rows), 1)


if __name__ == "__main__":
    unittest.main()
