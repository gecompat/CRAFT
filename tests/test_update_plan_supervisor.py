"""Use installed synthetic wheels and a separate supervisor with deterministic SQL evidence."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
from queue import Queue
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

from craft_app import installer
from craft_app.service import Rights, _authority
from craft_app.update_plan import PlanError, Release, UpdateCoordinator, VersionRules, build_plan
from craft_app.update_plan_cache import FilePackageCache
from craft_app.update_plan_installer import InstalledReleaseBackend
from craft_app.update_plan_live import LiveMaintenanceBackend, MaintenanceGate
from craft_app.update_plan_protection import SqlProtectionEvidence
from test_update_plan import Interruption
import test_update_plan_installer as fixture
from test_update_plan_live import FixtureStore


class FixtureEvidence(SqlProtectionEvidence):
    @contextmanager
    def pin(self, authority, policy, *, catalog):
        yield policy == self.confirmed


class ExternalInstallerTests(unittest.TestCase):
    def setUp(self):
        files = TemporaryDirectory(prefix="live-installer-")
        self.addCleanup(files.cleanup)
        self.area = Path(files.name).resolve()
        catalog, authority = str(uuid4()), str(uuid4())
        self.gate = MaintenanceGate.create(self.area / "gate", [catalog])
        self.catalog = FixtureStore(catalog, "catalog", self.gate)
        self.authority = FixtureStore(authority, "authority")
        self.catalog._database, self.authority._database = "synthetic_catalog", "synthetic_authority"
        self.rights = Rights(self.authority)
        self.rights.change("synthetic_reader", ["page"])
        self.ticket = self.rights.issue("synthetic_reader")
        self.evidence = FixtureEvidence(None, database="synthetic_evidence", evidence_id=str(uuid4()))
        self.evidence.confirmed = _authority(self.authority.load()[1])
        environment = patch.dict(os.environ, {
            "CRAFT_HOST": "synthetic_service", "CRAFT_MAINTENANCE_GATE": str(self.gate.path),
            "CRAFT_DB": self.catalog._database, "CRAFT_DB_ID": catalog,
            "CRAFT_AUTH_DB": self.authority._database, "CRAFT_AUTH_DB_ID": authority,
        })
        environment.start()
        self.addCleanup(environment.stop)

    def install_pair(self, *, compatible_return=True):
        first = fixture.make_bundle(self.area / "a", "1.0", live=True, maintenance=compatible_return)
        second = fixture.make_bundle(self.area / "b", "2.0", live=True, maintenance=True)
        self.artifacts = {first.artifact, second.artifact}
        directory = self.area / "cache"
        directory.mkdir(mode=0o700)
        self.cache = FilePackageCache(directory, allows_artifact=lambda artifact: artifact in self.artifacts,
                                      pinned_usage=None)
        self.cache.store(first)
        self.cache.store(second)
        with socket.socket() as reservation:
            reservation.bind((socket.inet_ntoa(socket.INADDR_LOOPBACK.to_bytes(4, "big")), 0))
            self.root, _ = fixture.InstallerPlanTests.install(self, "portal", first, reservation, probe=False)
        old, new = Release("1.0", first.artifact, sequence=1), Release("2.0", second.artifact, sequence=2)
        self.plan = build_plan({"portal": old}, {"portal": (new,)}, {"portal": "2.0"}, {})

    @contextmanager
    def supervisor(self, instance="portal", **environment):
        command = [sys.executable, "-B", "-m", "craft_app.installer", "serve", "--root", self.root]
        if instance is not None:
            command.extend(("--plan-instance", instance))
        with subprocess.Popen(command, env=dict(os.environ, **environment), stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL) as child:
            line = Queue()
            reader = Thread(target=lambda: line.put(child.stdout.readline()), daemon=True)
            reader.start()
            try:
                self.assertEqual(json.loads(line.get(timeout=30)), {"ready": True})
                yield child
            finally:
                if child.poll() is None:
                    try:
                        installer.execute(SimpleNamespace(action="stop", root=self.root))
                        child.wait(timeout=20)
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.wait(timeout=20)
                reader.join(timeout=5)

    def backend(self, *, live=True):
        return InstalledReleaseBackend("portal", self.root, self.cache, self.catalog, self.authority,
                                       qualifies=lambda artifact, _: artifact in self.artifacts,
                                       authorize=lambda *_: None, rules=lambda _: VersionRules(),
                                       authorize_rules=lambda *_: None, live_supervisor=live)

    def coordinator(self, deployment):
        return UpdateCoordinator(self.area, LiveMaintenanceBackend(
            self.gate, deployment, {"portal": (self.catalog, self.rights)}, check_protection=self.evidence))

    def assert_closed(self):
        with self.assertRaises(PermissionError):
            with self.gate.admit(self.catalog._identity):
                self.fail("An unresolved plan opened traffic.")

    def test_running_update_waits_for_current_rights_and_verified_resume(self):
        self.install_pair()
        with self.supervisor() as child, self.backend() as deployment:
            coordinator = self.coordinator(deployment)
            release = coordinator.backend.release

            def change_rights(plan, versions):
                self.rights.change("synthetic_reader", [])
                release(plan, versions)

            with patch.object(coordinator.backend, "release", side_effect=change_rights):
                result = coordinator.execute(self.plan, self.plan.fingerprint)
            self.assertEqual(result.update, "blocked")
            self.assertEqual(installer._state(self.root)["generation"], 2)
            self.assertIsNone(child.poll())
            self.assert_closed()
        with self.backend(live=False) as deployment:
            self.assertEqual(self.coordinator(deployment).resume().update, "blocked")
            self.assert_closed()
        self.evidence.confirmed = _authority(self.authority.load()[1])
        with patch.dict(os.environ, {"CRAFT_HOST": "synthetic_other"}), self.supervisor(), self.backend() as deployment:
            result = self.coordinator(deployment).resume()
            self.assertEqual(result.update, "blocked")
            self.assertIn("original supervision mode and SQL binding", result.error)
            self.assert_closed()
        with self.supervisor() as child, self.backend() as deployment:
            self.assertEqual(self.coordinator(deployment).resume().update, "succeeded")
            self.assertIsNone(child.poll())
            self.assertEqual(self.rights.check(self.ticket), set())
            with self.gate.admit(self.catalog._identity):
                pass

    def test_foreign_or_unconfigured_supervisor_never_switches(self):
        self.install_pair()
        with self.supervisor(None) as child, self.backend() as deployment:
            result = self.coordinator(deployment).execute(self.plan, self.plan.fingerprint)
            self.assertEqual(result.rollback, "blocked")
            self.assertIsNone(child.poll())
        mismatches = (("another", {}), ("portal", {"CRAFT_DB_ID": str(uuid4())}),
                      ("portal", {"CRAFT_AUTH_DB_ID": str(uuid4())}),
                      ("portal", {"CRAFT_HOST": "synthetic_other"}),
                      ("portal", {"CRAFT_MAINTENANCE_GATE": str(MaintenanceGate.create(
                          self.area / "other-gate", [self.catalog._identity]).path)}))
        for instance, environment in mismatches:
            with self.subTest(instance=instance, field=tuple(environment)):
                with self.supervisor(instance, **environment) as child, self.backend() as deployment:
                    self.assertEqual(self.coordinator(deployment).resume().rollback, "blocked")
                    self.assertIsNone(child.poll())
                    self.assertEqual(installer._state(self.root)["generation"], 1)
                    self.assert_closed()
        with self.supervisor(), self.backend() as deployment:
            self.assertEqual(self.coordinator(deployment).resume().rollback, "restored")
            with self.gate.admit(self.catalog._identity):
                pass

    def test_interruption_after_live_switch_without_completion_keeps_gate_closed(self):
        self.install_pair()
        with self.supervisor(), self.backend() as deployment:
            send = installer._send

            def interrupt(root, action, state, candidate, **kwargs):
                result = send(root, action, state, candidate, **kwargs)
                if action == "plan-switch":
                    raise Interruption
                return result

            with patch.object(installer, "_send", side_effect=interrupt):
                with self.assertRaises(Interruption):
                    self.coordinator(deployment).execute(self.plan, self.plan.fingerprint)
            self.assertEqual(installer._state(self.root)["generation"], 2)
            self.assert_closed()
        with self.supervisor(), self.backend() as deployment:
            self.assertEqual(self.coordinator(deployment).resume().rollback, "blocked")
            self.assertEqual(installer._state(self.root)["generation"], 2)
            self.assert_closed()

    def test_confirmed_inverse_switch_uses_same_supervisor(self):
        self.install_pair()
        with self.supervisor() as child, self.backend() as deployment:
            coordinator = self.coordinator(deployment)
            verify = coordinator.backend.verify

            def reject_target(plan, versions):
                if versions == plan.targets:
                    raise PlanError("Synthetic forward verification failed.")
                verify(plan, versions)

            with patch.object(coordinator.backend, "verify", side_effect=reject_target):
                result = coordinator.execute(self.plan, self.plan.fingerprint)
            self.assertEqual((result.update, result.rollback), ("failed", "restored"))
            self.assertEqual(installer._state(self.root)["generation"], 3)
            self.assertIsNone(child.poll())
            with self.gate.admit(self.catalog._identity):
                pass

    def test_incompatible_return_is_refused_before_sealing_or_switching(self):
        self.install_pair(compatible_return=False)
        with self.supervisor() as child, self.backend() as deployment:
            with self.assertRaisesRegex(PlanError, "target and return bundles"):
                self.coordinator(deployment).execute(self.plan, self.plan.fingerprint)
            self.assertEqual(installer._state(self.root)["generation"], 1)
            self.assertIsNone(child.poll())
            with self.gate.admit(self.catalog._identity):
                pass
