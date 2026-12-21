"""Synthetic tests for the installer transaction and the approval boundary."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
from io import StringIO
from importlib.util import find_spec
import json
from pathlib import Path
import socket
import tempfile
from threading import Thread
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4
from zipfile import ZipFile

from craft_app import installer as app
from craft_app import _installer_packages as packages


class InstallerTests(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory(prefix=f"installer-{uuid4().hex}-")
        self.addCleanup(area.cleanup)
        self.area = Path(area.name).resolve()
        self.root = app._root(self.area / "install", True)
        self.name = "craft_evidence-1.0-py3-none-any.whl"
        self.manifest = {"schema": 1, "release": "example",
                         "commits": {"craft-evidence": "a" * 40,
                                     "craft-evidence-shared": "b" * 40},
                         "wheels": {self.name: "1" * 64}}
        self.profile = {"schema": 1, "services": [
            {"name": "portal", "bind": "127.0.0.1", "port": 8500}]}

    def slot(self):
        key = uuid4().hex
        path = self.root / ("slot-" + key)
        path.mkdir()
        owner = app.read(self.root / "installation.json")
        app._write(path / "owner.json", dict(owner, slot=key))
        receipt = {"manifest": self.manifest, "versions": {}}
        app._write(path / "receipt.json", receipt)
        return {"slot": key, "config": self.profile, "receipt": app._digest(receipt)}

    def state(self):
        state = {"schema": 1, "generation": 1, "probe": True,
                 "current": self.slot(), "previous": None}
        app._commit(self.root, None, state)
        return state

    def test_refuse_foreign_files_and_duplicate_keys(self):
        foreign = self.area / "foreign"
        foreign.mkdir(mode=0o700)
        note = foreign / "note"
        note.write_text('{"schema": 1, "schema": 0}')
        with self.assertRaises(app.InstallationError):
            app._root(foreign, True)
        with self.assertRaises(app.InstallationError):
            app.read(note)
        self.assertEqual(list(foreign.iterdir()), [note])

    def test_lock_blocks_competing_changes_and_releases_on_exit(self):
        with app._lock(self.root / "server.lock"):
            self.assertTrue(app._running(self.root))
        self.assertFalse(app._running(self.root))

    def test_unknown_or_missing_origin_and_path_escape(self):
        for fields in ({"schema": True}, {"commits": {}}, {"release": "../bad"},
                       {"wheels": {"../" + self.name: "0" * 64}},
                       {"wheels": {self.name: "digest"}}, {"extra": True}):
            with self.subTest(fields=fields), self.assertRaises(app.InstallationError):
                packages._index(dict(self.manifest, **fields))

    def test_no_bootstrap_on_missing_or_mismatched_wheel(self):
        inventory = self.area / "manifest.json"
        app._write(inventory, self.manifest)
        args = ["installer", "install", "--root", str(self.root), "--probe", "--wheelhouse",
                str(self.area), "--manifest", str(inventory), "--config", "synthetic-private"]
        with patch.object(app.sys, "argv", args), patch.object(packages, "_run") as process:
            for expected in ("absent", "mismatch"):
                output = StringIO()
                with redirect_stderr(output):
                    self.assertEqual(app.main(), 1)
                self.assertIn(expected, output.getvalue())
                self.assertNotIn("synthetic-private", output.getvalue())
                self.assertFalse(list(self.root.glob("slot-*")))
                self.assertFalse((self.root / "state.json").exists())
                (self.area / self.name).write_bytes(b"synthetic")
            process.assert_not_called()

    def test_verified_copy_still_requires_shared(self):
        wheel = self.area / self.name
        with ZipFile(wheel, "w") as data:
            data.writestr("craft_evidence-1.0.dist-info/METADATA",
                          "Name: craft-evidence\nVersion: 1.0\n")
            data.writestr("craft_evidence-1.0.dist-info/WHEEL", "Wheel-Version: 1.0\n")
            data.writestr("craft_evidence-1.0.dist-info/RECORD", "")
            data.writestr("vendor/other.dist-info/METADATA", "Name: other\nVersion: 2\n")
        self.manifest["wheels"][self.name] = hashlib.sha256(wheel.read_bytes()).hexdigest()
        inventory = self.area / "manifest.json"
        app._write(inventory, self.manifest)
        with self.assertRaisesRegex(app.InstallationError, "commits"):
            packages.provision(self.root, self.area, inventory)
        with ZipFile(wheel, "a") as data:
            data.writestr("other.dist-info/METADATA", "Name: other\nVersion: 2\n")
        with self.assertRaisesRegex(app.InstallationError, "top-level"):
            packages._copy_verified(wheel, self.root / wheel.name, hashlib.sha256(wheel.read_bytes()).hexdigest())

    def test_migration_preserves_explicit_values_without_mutating_input(self):
        legacy = {"schema": 0, "bind": "::1", "port": 65535, "modules": ["knowledge"],
                  "external_url": "https://example.org/base", "trusted_proxy": "::1"}
        plan = app.migrate(legacy)
        self.assertEqual(plan["services"], [{"name": "portal", "bind": "::1", "port": 65535}])
        for name in ("modules", "external_url", "trusted_proxy"):
            self.assertEqual(plan[name], legacy[name])
        self.assertEqual(legacy["schema"], 0)
        with self.assertRaises(app.InstallationError):
            app.migrate(dict(legacy, extra=True))

    def test_recover_staged_slot_preserves_current_and_previous(self):
        old = self.state()
        state = dict(old, generation=2, previous=old["current"], current=self.slot())
        app._commit(self.root, old, state)
        candidate = self.slot()
        app._transaction(self.root, state, candidate["slot"])
        app._collect(self.root)
        self.assertEqual(app._state(self.root), state)
        self.assertEqual(len(list(self.root.glob("slot-*"))), 2)
        (self.root / "state.json").unlink()
        with self.assertRaises(app.InstallationError):
            app._collect(self.root)
        self.assertEqual(len(list(self.root.glob("slot-*"))), 2)

    def test_incomplete_or_modified_state_keeps_all_slots(self):
        state = self.state()
        pending = self.slot()
        app._transaction(self.root, state, pending["slot"])
        for field in ("current", "previous"):
            for bad in (None, {}, {"config": self.profile}):
                if field == "previous" and bad is None:
                    continue
                damaged = dict(state, **{field: bad})
                app._replace(self.root / "state.json", damaged)
                app._replace(self.root / "confirmed.json", app._confirmation(damaged))
                with self.assertRaises(app.InstallationError):
                    app._collect(self.root)
                self.assertEqual(len(list(self.root.glob("slot-*"))), 2)
        app._replace(self.root / "confirmed.json", app._confirmation(state))
        state["current"]["config"].update(external_url="https://example.org",
                                          trusted_proxy="127.0.0.1")
        app._replace(self.root / "state.json", state)
        with self.assertRaisesRegex(app.InstallationError, "Unconfirmed"):
            app._state(self.root)
        with self.assertRaises(app.InstallationError):
            app.Supervisor(self.root).load(state)
        self.assertEqual(len(list(self.root.glob("slot-*"))), 2)

    def test_only_retire_the_explicit_previous_slot(self):
        old = self.state()
        state = dict(old, generation=2, previous=old["current"], current=self.slot())
        app._commit(self.root, old, state)
        unrelated = self.slot()
        candidate = dict(state, generation=3, current=self.slot(), previous=state["current"])
        app._transaction(self.root, state, candidate["current"]["slot"], candidate)
        app._commit(self.root, state, candidate)
        app._collect(self.root)
        self.assertTrue(app._slot(self.root, unrelated["slot"]).exists())
        self.assertEqual(app._state(self.root), candidate)
        self.assertEqual(len(list(self.root.glob("slot-*"))), 3)

    def test_interrupted_confirmation_restores_last_complete_generation(self):
        old = self.state()
        candidate = dict(old, generation=2, current=self.slot(), previous=old["current"])
        replace = app._replace

        def interrupted(path, value):
            if path.name == "confirmed.json":
                raise OSError
            replace(path, value)

        with patch.object(app, "_replace", side_effect=interrupted), self.assertRaises(OSError):
            app._commit(self.root, old, candidate)
        self.assertEqual(app._state(self.root), old)

    def test_reject_implicit_normalization_change_on_update_and_rollback(self):
        old = self.state()
        state = dict(old, generation=2, previous=old["current"], current=self.slot())
        app._commit(self.root, old, state)
        changed = app.migrate({"schema": 0, "bind": "127.0.0.1", "port": 8501})
        receipt = {"manifest": self.manifest, "versions": {}}
        for action in ("update", "rollback", "restart"):
            args = Mock(action=action, config=None, confirm_proxy=True)
            with self.subTest(action=action), patch.object(app, "provision", return_value=receipt), \
                    patch.object(app, "inspect_config", return_value=changed):
                with self.assertRaisesRegex(app.InstallationError, "--config"):
                    app._candidate(self.root, state, args)
                app._collect(self.root)
                self.assertEqual(app._state(self.root), state)
                self.assertEqual(len(list(self.root.glob("slot-*"))), 2)

    def test_raced_bind_or_failed_commit_restarts_previous_worker(self):
        old = self.state()
        candidate = dict(old, generation=2, current=self.slot(), previous=old["current"])
        for commit_fails in (False, True):
            with self.subTest(commit=commit_fails):
                first = Mock()
                new = Mock()
                restored = Mock()
                service = app.Supervisor(self.root)
                service.worker = first
                starts = [new if commit_fails else OSError("synthetic-private"), restored]
                with patch.object(app, "_start", side_effect=starts) as launch, \
                        patch.object(app, "_validate", return_value=old["current"]), \
                        patch.object(app, "_replace", side_effect=OSError("synthetic-private")):
                    with self.assertRaisesRegex(app.InstallationError, "restored") as failure:
                        service.switch(old, candidate)
                self.assertNotIn("synthetic-private", str(failure.exception))
                self.assertEqual(launch.call_args.args[1], old["current"])
                self.assertIs(service.worker, restored)
                self.assertEqual(app._state(self.root), old)
                first.wait.assert_called_once()
                self.assertEqual(new.wait.called, commit_fails)

    def test_stale_stop_does_not_close_current_worker(self):
        self.state()
        service = app.Supervisor(self.root)
        service.worker = Mock()
        service.worker.poll.return_value = None
        app._write(self.root / "request.json", {"action": "stop", "generation": 0, "id": "stale"})
        stop = Mock()
        stop.wait.side_effect = [False, True]
        with redirect_stdout(StringIO()):
            service.run(stop)
        service.worker.wait.assert_not_called()
        self.assertIn("Stale", app.read(self.root / "reply.json")["error"])

    def test_summary_excludes_endpoints_and_sensitive_url_parts(self):
        state = self.state()
        state["current"]["config"].update(external_url="https://example.org/synthetic-private",
                                          trusted_proxy="127.0.0.2")
        report = json.dumps(app._summary(self.root, state, False))
        for value in ("synthetic-private", "example.org", "127.0.0.1", "127.0.0.2"):
            self.assertNotIn(value, report)

    def test_lan_warning_and_transport_summary(self):
        state = self.state()
        record = state["current"]
        config = record["config"]
        config.update(external_url="http://localhost:8500", lan_http_acknowledged=True)
        warnings = StringIO()
        with patch.object(app, "inspect_config", return_value=config), redirect_stderr(warnings):
            app._validate(self.root, record, True, False)
        self.assertIn("credentials, sessions and content", json.loads(warnings.getvalue())["warning"])
        report = app._summary(self.root, state, False)
        self.assertTrue(report["lan_http"])
        self.assertFalse(report["tls"] or report["proxy"])
        del config["lan_http_acknowledged"]
        config.update(external_url="https://localhost:8500",
                      tls={"certfile": "private-cert", "keyfile": "private-key"})
        report = app._summary(self.root, state, False)
        self.assertTrue(report["tls"])
        self.assertFalse(report["lan_http"] or report["proxy"])
        self.assertNotIn("private-", json.dumps(report))

    @unittest.skipUnless(find_spec("craft_shared") and find_spec("cryptography"),
                         "Requires portal runtime dependencies")
    def test_supervisor_tls_health_uses_configured_identity(self):
        from craft_app import local_tls, portal

        endpoint = self.profile["services"][0]
        with socket.socket() as available:
            available.bind((endpoint["bind"], 0))
            endpoint["port"] = available.getsockname()[1]
        tls = local_tls.create(self.area / "tls", "portal.example")
        self.profile.update(tls=tls, external_url=f"https://portal.example:{endpoint['port']}")
        service = Mock(spec=["rights", "search"])
        service.search.side_effect = [{"hits": [], "partial": False}, PermissionError()]
        worker = Mock()
        worker.poll.return_value = None
        with portal.serve(service, uuid4().hex, config=self.profile) as server:
            thread = Thread(target=server.serve_forever, args=(0.02,))
            thread.start()
            try:
                app._health(worker, endpoint, self.profile)
                wrong = dict(self.profile, external_url=f"https://other.example:{endpoint['port']}")
                with self.assertRaises(app.InstallationError):
                    app._health(worker, endpoint, wrong)
                other = local_tls.create(self.area / "other", "portal.example")
                with self.assertRaises(app.InstallationError):
                    app._health(worker, endpoint, dict(self.profile, tls=other))
                service.rights.check.assert_called_once()
            finally:
                server.shutdown()
                thread.join()
