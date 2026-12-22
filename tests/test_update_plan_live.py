"""Verify durable gates against the coordinator using synthetic catalog data."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Event
import unittest
from unittest.mock import patch
from uuid import uuid4

from craft_app.service import Rights, _authority
from craft_app.store import Store
from craft_app.update_plan import PlanError, Requirement, UpdateCoordinator, build_plan
from craft_app.update_plan_live import LiveMaintenanceBackend, MaintenanceGate
from craft_app.update_plan_protection import SqlProtectionEvidence
from test_update_plan import FakeBackend, Interruption, release


class FixtureStore(Store):
    """Keep SQL observations synthetic. All admission uses the actual gate."""

    def __init__(self, identity, role, gate=None):
        super().__init__()
        self._identity = identity
        self._runtime = role
        self._gate = gate

    def load(self):
        with self._traffic():
            return super().load()

    def commit(self, generation, state):
        with self._traffic():
            return super().commit(generation, state)


class LiveUpdateTest(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory(prefix=f"craft-live-{uuid4().hex[:8]}-")
        self.addCleanup(area.cleanup)
        self.area = Path(area.name).resolve()
        self.addCleanup(self.assert_cleanup, area)
        identities = [str(uuid4()) for _ in range(3)]
        self.gate = MaintenanceGate.create(self.area / "gate.sqlite3", identities)
        self.catalog = FixtureStore(identities[0], "catalog", self.gate)
        self.related = FixtureStore(identities[1], "catalog", self.gate)
        self.control = FixtureStore(identities[2], "catalog", self.gate)
        self.rights = Rights(FixtureStore(str(uuid4()), "authority"))
        self.rights.change("sample_reader", ["old_page"])
        self.ticket = self.rights.issue("sample_reader")
        self.catalog.commit(0, {"items": {"old_page": {}}, "settings": {"number": 0}})
        self.witness = _authority(self.rights.store.load()[1])
        self.old = {"shared": release("shared", "A", 1),
                    "basis": release("basis", "A", 1, Requirement("shared", ("A", "B"))),
                    "module": release("module", "A", 1, Requirement("basis", ("A", "B"))),
                    "control": release("control", "A", 1)}
        self.new = {"shared": release("shared", "B", 2),
                    "basis": release("basis", "B", 2, Requirement("shared", ("B",))),
                    "module": release("module", "B", 2, Requirement("basis", ("B",))),
                    "control": self.old["control"]}
        self.plan = build_plan(self.old, {name: (item,) for name, item in self.new.items()},
                               {"module": "B"}, {})
        self.deployment = FakeBackend(self.old)
        self.backend, self.coordinator = self.reopen()

    def assert_cleanup(self, area):
        area.cleanup()
        self.assertFalse(self.area.exists())

    def protection(self, name, actual):
        return actual == self.witness

    def reopen(self, *, protection=None):
        self.gate = MaintenanceGate(self.gate.path)
        self.catalog._gate = self.related._gate = self.control._gate = self.gate
        bindings = {"shared": (self.catalog, self.rights),
                    "basis": (self.related, self.rights),
                    "module": (self.catalog, self.rights),
                    "control": (self.control, self.rights)}
        backend = LiveMaintenanceBackend(self.gate, self.deployment, bindings,
                                         check_protection=protection or self.protection)
        return backend, UpdateCoordinator(self.area, backend)

    def execute(self, plan=None):
        plan = plan or self.plan
        return self.coordinator.execute(plan, plan.fingerprint)

    def assert_closed(self):
        with self.assertRaises(PermissionError):
            self.catalog.load()
        with self.assertRaises(PermissionError):
            self.related.load()
        with self.assertRaises(PermissionError):
            self.catalog.commit(1, {})
        with self.assertRaises(PermissionError):
            with self.catalog.request(self.rights.store, self.ticket, action="open"):
                self.fail("A closed catalog admitted an application request")
        self.assertEqual(self.control.load(), (0, {}))

    def confirm_new_data(self):
        self.rights.retire("old_page")
        self.rights.change("sample_reader", ["new_page"])
        self.witness = _authority(self.rights.store.load()[1])
        version, _ = self.catalog.load()
        current = {"items": {"new_page": {}}, "deleted": ["old_page"], "settings": {"number": 1}}
        self.catalog.commit(version, current)
        return version + 1, current

    def test_interrupted_dependency_switch_recovers_under_a_persistent_gate(self):
        self.deployment.interrupt = ("forward", "module")
        baseline = self.catalog.load()
        with self.assertRaises(Interruption):
            self.execute()
        self.backend, self.coordinator = self.reopen()
        self.assert_closed()
        check = """
import sys
from craft_app.update_plan_live import MaintenanceGate
gate = MaintenanceGate(sys.argv[1])
try:
    with gate.admit(sys.argv[2]):
        raise AssertionError("The restarted process admitted traffic.")
except PermissionError:
    print("closed")
"""
        child = subprocess.run([sys.executable, "-B", "-c", check, str(self.gate.path),
                                self.catalog._identity], check=True, capture_output=True,
                               timeout=15, text=True)
        self.assertEqual(child.stdout.strip(), "closed")
        result = self.coordinator.resume()
        self.assertEqual((result.update, result.rollback), ("failed", "restored"))
        self.assertEqual(self.catalog.load(), baseline)
        self.assertEqual(self.deployment.calls, [
            ("forward", "shared"), ("forward", "basis"), ("forward", "module"),
            ("rollback", "module"), ("rollback", "basis"), ("rollback", "shared"),
        ])

    def test_manual_return_preserves_new_generation_settings_and_revocation(self):
        self.assertEqual(self.execute().update, "succeeded")
        expected = self.confirm_new_data()
        self.deployment.live["basis"] = replace(self.deployment.live["basis"], settings="updated")
        catalog = {name: (item,) for name, item in self.old.items()}
        plan = build_plan(self.new, catalog, {"shared": "A"}, {}, manual_return="shared")
        result = self.execute(plan)
        self.assertEqual(result.update, "succeeded")
        self.assertEqual(result.skip_proposal, ("shared", "B"))
        self.assertEqual(self.catalog.load(), expected)
        self.assertEqual(self.rights.check(self.ticket), {"new_page"})
        self.assertEqual(self.deployment.live["basis"].settings, "updated")

    def test_invalid_backward_compatibility_leaves_running_installation_available(self):
        self.assertEqual(self.execute().update, "succeeded")
        expected = self.confirm_new_data()
        self.deployment.no_recovery.add("shared")
        plan = build_plan(self.new, {name: (item,) for name, item in self.old.items()},
                          {"shared": "A"}, {}, manual_return="shared")
        with self.assertRaisesRegex(PlanError, "No lossless return"):
            self.execute(plan)
        self.assertEqual(len(self.deployment.calls), 3)
        self.assertEqual(self.catalog.load(), expected)

    def test_unknown_newer_generation_blocks_rollback_and_never_partially_opens(self):
        self.deployment.interrupt = ("forward", "module")
        with self.assertRaises(Interruption):
            self.execute()
        # Emulate an unexpected external generation. The normal Store commit
        # path above is denied; the fixture plays the role of operator SQL.
        original = Store.load(self.catalog)
        Store.commit(self.catalog, original[0], original[1] | {"unexpected": True})
        self.backend, self.coordinator = self.reopen()
        result = self.coordinator.resume()
        self.assertEqual(result.rollback, "blocked")
        self.assertIn("confirmed catalog generation changed", result.rollback_error)
        self.assertEqual(len(self.deployment.calls), 3)
        self.assert_closed()
        self.assertTrue(Store.load(self.catalog)[1]["unexpected"])

    def test_revocation_between_verification_and_open_requires_current_proof(self):
        release_gate = self.backend.release

        def late_revocation(plan, versions):
            self.rights.change("sample_reader", [])
            release_gate(plan, versions)

        with patch.object(self.backend, "release", side_effect=late_revocation):
            result = self.execute()
        self.assertEqual(result.update, "blocked")
        self.assertIn("Current protection", result.error)
        self.assert_closed()
        self.witness = _authority(self.rights.store.load()[1])
        self.backend, self.coordinator = self.reopen()
        self.assertEqual(self.coordinator.resume().update, "succeeded")
        self.assertEqual(self.rights.check(self.ticket), set())

    def test_independent_proof_stays_pinned_through_release(self):
        evidence = SqlProtectionEvidence(lambda: self.fail("Unexpected SQL connection"),
                                         database="witness", evidence_id=str(uuid4()))
        pins = set()
        @contextmanager
        def proof(authority, policy, *, catalog):
            self.assertIs(authority, self.rights.store)
            self.assertEqual(policy, self.witness)
            pins.add(catalog._identity)
            try:
                yield True
            finally:
                pins.remove(catalog._identity)

        @contextmanager
        def observed(verify, sealed):
            with verify(sealed):
                self.assertEqual(pins, {self.catalog._identity, self.related._identity})
                yield

        with patch.object(evidence, "pin", proof):
            self.backend, self.coordinator = self.reopen(protection=evidence)
            release_gate = self.gate._release

            def release(plan, identities, versions, verify):
                return release_gate(plan, identities, versions, lambda sealed: observed(verify, sealed))

            with patch.object(self.gate, "_release", side_effect=release):
                self.assertEqual(self.execute().update, "succeeded")
        self.assertEqual(pins, set())

    def test_proof_cannot_use_either_managed_database(self):
        self.catalog._database, self.rights.store._database = "catalog", "authority"
        for name in ("CATALOG", "authority"):
            evidence = SqlProtectionEvidence(lambda: self.fail("Unexpected SQL connection"),
                                             database=name, evidence_id=str(uuid4()))
            with self.assertRaisesRegex(PlanError, "independent of both"):
                with evidence.pin(self.rights.store, self.witness, catalog=self.catalog):
                    self.fail("A managed database supplied its own proof")

    def test_restart_after_open_does_not_reinterpret_later_writes(self):
        release_gate = self.backend.release

        def interrupted_release(plan, versions):
            release_gate(plan, versions)
            raise Interruption()

        with patch.object(self.backend, "release", side_effect=interrupted_release):
            with self.assertRaises(Interruption):
                self.execute()
        expected = self.confirm_new_data()
        self.backend, self.coordinator = self.reopen(protection=lambda name, state: None)
        self.assertEqual(self.coordinator.resume().update, "succeeded")
        self.assertEqual(self.catalog.load(), expected)
        self.assertEqual(self.rights.check(self.ticket), {"new_page"})
        self.assertEqual(len(self.deployment.calls), 3)

    def test_missing_coverage_and_nonaffirmative_protection_block_before_switch(self):
        self.backend.catalogs.pop("module")
        with self.assertRaisesRegex(PlanError, "explicit catalog binding"):
            self.execute()
        for absent in (False, None):
            self.backend, self.coordinator = self.reopen(protection=lambda name, state: absent)
            with self.assertRaisesRegex(PlanError, "Current protection"):
                self.execute()
        self.assertEqual(self.deployment.calls, [])
        self.assertEqual(self.catalog.load()[0], 1)

    def test_catalog_operations_fail_closed_when_gate_file_is_missing(self):
        self.gate.path.unlink()
        with self.assertRaises(PermissionError):
            self.catalog.load()
        self.assertFalse(self.gate.path.exists())

    def test_quiesce_drains_a_compound_operation_before_closing(self):
        closing_gate = Event()
        sealed = Event()
        connect = self.gate._connect

        def watch(statement):
            if statement == "BEGIN EXCLUSIVE":
                closing_gate.set()

        def monitored_connection():
            db = connect()
            db.set_trace_callback(watch)
            return db

        def quiesce():
            self.backend.quiesce(self.plan)
            sealed.set()

        with patch.object(self.gate, "_connect", side_effect=monitored_connection), \
                ThreadPoolExecutor(max_workers=1) as pool:
            with self.catalog._traffic():
                maintenance = pool.submit(quiesce)
                self.assertTrue(closing_gate.wait(5))
                self.assertFalse(sealed.is_set())
                version, data = self.catalog.load()
                self.catalog.commit(version, data | {"completed": True})
            maintenance.result(timeout=10)
        self.assertTrue(sealed.is_set())
        self.assert_closed()
        self.assertTrue(Store.load(self.catalog)[1]["completed"])


if __name__ == "__main__":
    unittest.main()
