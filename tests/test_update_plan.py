from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest
from uuid import uuid4

from craft_app.update_plan import (
    Observation, PlanError, Release, Requirement, UpdateCoordinator, VersionRules, build_plan,
    known_updates,
)
from craft_app.update_plan_packages import (
    CacheSnapshot, Package, RetentionPolicy, prune, removable, resolve_retention
)


def release(name, version, sequence, *requires):
    return Release(version, f"{name}-{version}", tuple(requires), sequence=sequence)


def observation(package):
    return Observation(package.artifact, "1", "1", "settings", "original", "read")


class Interruption(BaseException):
    pass


class FakeBackend:
    def __init__(self, installed):
        self.live = {name: observation(package) for name, package in installed.items()}
        self.policies = {}
        self.effects = {}
        self.calls = []
        self.failure = None
        self.interrupt = None
        self.interrupt_release = False
        self.with_writes = False
        self.bad_protection = False
        self.blocked = set()
        self.no_recovery = set()
        self.gated = False
        self.authorized = True
        self.forward_verified = False

    def authorize(self, plan, approval):
        if not self.authorized or approval != plan.fingerprint:
            raise PlanError("Missing or stale approval.")

    def authorize_version_rules(self, instance, approval):
        if approval != "admin":
            raise PlanError("Missing rules approval.")

    def version_rules(self, instance):
        return self.policies.get(instance, VersionRules())

    def observe(self, instance):
        value = self.live[instance]
        return replace(value, protection="") if self.bad_protection else value

    def check(self, step, current, target, *, mode, operation, origin):
        if target.artifact in self.blocked or not self.observe(step.instance) == current:
            raise PlanError(f"Package unavailable or state changed for {step.instance}.")
        if ((mode == "rollback" or target.sequence < step.before.sequence)
                and step.instance in self.no_recovery):
            raise PlanError(f"No lossless return for {step.instance}.")

    def quiesce(self, plan):
        self.gated = True

    def switch(self, step, current, target, *, mode, operation, origin):
        if not self.gated:
            raise AssertionError("Ungated write")
        name = step.instance
        self.calls.append((mode, name))
        self.effects[operation] = "restored" if mode == "rollback" else "requires-rollback"
        if mode == "forward" and self.failure == name:
            self.live[name] = replace(current, generation="partial", schema="partial")
            if self.with_writes:
                # The authoritative observation includes confirmed data and rights
                # changes that must survive the program switch.
                self.live["basis"] = replace(self.live["basis"], data="original+one",
                                             settings="new-setting", protection="revoked+deleted")
            raise PlanError(f"Partial update failed for {name}.")
        schema = origin.schema if mode == "rollback" else str(target.sequence)
        self.live[name] = replace(current, release=target.artifact, schema=schema,
                                  generation=str(len(self.calls) + 1))
        if self.interrupt == (mode, name):
            self.interrupt = None
            raise Interruption()

    def effect(self, step, current, origin, operation):
        return self.effects.get(operation, "untouched" if current == origin else "unknown")

    def verify(self, plan, versions):
        if not self.gated:
            raise PlanError("The readiness check requires a gate.")
        if any(self.live[name].release != item.artifact for name, item in versions.items()):
            raise PlanError("The live software versions disagree.")
        self.forward_verified = self.forward_verified or versions == plan.targets

    def release(self, plan, versions):
        # Idempotent release keyed by plan. Simulate an interruption immediately
        # after a committed release and before the coordinator updates its journal.
        if self.gated:
            self.verify(plan, versions)
            self.gated = False
        if self.interrupt_release:
            self.interrupt_release = False
            raise Interruption()


class UpdatePlanTest(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory(prefix=f"update-plan-{uuid4().hex[:8]}-")
        self.addCleanup(area.cleanup)
        self.area = Path(area.name).resolve()
        self.addCleanup(self.assert_cleanup, self.area, area)
        self.old = {"shared": release("shared", "A", 1),
                    "basis": release("basis", "A", 1, Requirement("shared", ("A", "B"))),
                    "module": release("module", "A", 1, Requirement("basis", ("A", "B"))),
                    "control": release("control", "A", 1)}
        self.new = {"shared": release("shared", "B", 2),
                    "basis": release("basis", "B", 2, Requirement("shared", ("B",))),
                    "module": release("module", "B", 2, Requirement("basis", ("B",))),
                    "control": release("control", "B", 2)}
        self.catalog = {name: (item,) for name, item in self.new.items()}
        self.backend = FakeBackend(self.old)
        self.coordinator = UpdateCoordinator(self.area, self.backend)
        self.plan = build_plan(self.old, self.catalog, {"module": "B"}, {})

    def assert_cleanup(self, path, area):
        area.cleanup()
        self.assertFalse(path.exists())

    def run_plan(self, plan=None, coordinator=None):
        plan = plan or self.plan
        return (coordinator or self.coordinator).execute(plan, plan.fingerprint)

    def test_dependency_changes_are_ordered_and_approval_covers_exact_scope(self):
        self.assertEqual([step.instance for step in self.plan.steps], ["shared", "basis", "module"])
        self.assertEqual(self.plan.targets["control"], self.old["control"])
        with self.assertRaisesRegex(PlanError, "requires approval"):
            self.coordinator.execute(self.plan)
        with self.assertRaisesRegex(PlanError, "stale approval"):
            self.coordinator.execute(self.plan, replace(self.plan, steps=self.plan.steps[:-1]).fingerprint)
        self.assertEqual(self.backend.calls, [])
        self.assertFalse(self.backend.gated)
        result = self.run_plan()
        self.assertEqual(result.update, "succeeded")
        self.assertTrue(self.backend.forward_verified)
        self.assertEqual(self.run_plan(), result)
        self.assertEqual(len(self.backend.calls), 3)

    def test_unchanged_consumer_incompatibility_is_detected(self):
        old = self.old | {"control": release("control", "A", 1, Requirement("shared", ("A",)))}
        with self.assertRaisesRegex(PlanError, "control and shared"):
            build_plan(old, {"shared": self.catalog["shared"]}, {"shared": "B"}, {})

    def test_rule_inserted_after_approval_blocks_entire_plan(self):
        self.backend.policies["basis"] = VersionRules(paused=True)
        with self.assertRaisesRegex(PlanError, "restriction blocks basis"):
            self.run_plan()
        self.assertEqual(self.backend.calls, [])
        self.assertFalse(self.backend.gated)

    def test_automatically_restores_all_effects_in_reverse_order(self):
        self.backend.failure = "module"
        before = self.backend.live.copy()
        result = self.run_plan()
        self.assertEqual((result.update, result.rollback), ("failed", "restored"))
        self.assertIn("Partial update", result.error)
        self.assertEqual(self.backend.calls, [
            ("forward", "shared"), ("forward", "basis"), ("forward", "module"),
            ("rollback", "module"), ("rollback", "basis"), ("rollback", "shared"),
        ])
        self.assertEqual(self.backend.live["control"], before["control"])
        for name in before:
            self.assertEqual(replace(self.backend.live[name], generation="1"), before[name])
        self.assertFalse(self.backend.gated)

    def test_confirmed_writes_and_current_access_survive_automatic_return(self):
        self.backend.failure = "module"
        self.backend.with_writes = True
        self.assertEqual(self.run_plan().rollback, "restored")
        self.assertEqual(self.backend.live["basis"].confirmed_state,
                         ("new-setting", "original+one", "revoked+deleted"))

    def test_non_lossless_return_blocks_all_inverse_steps_until_corrected(self):
        self.backend.failure = "module"
        self.backend.with_writes = True
        self.backend.no_recovery.add("basis")
        result = self.run_plan()
        self.assertEqual((result.update, result.rollback), ("failed", "blocked"))
        self.assertIn("module", result.error)
        self.assertIn("basis", result.rollback_error)
        self.assertTrue(self.backend.gated)
        self.assertEqual(len(self.backend.calls), 3)
        different = build_plan(self.old, self.catalog, {"control": "B"}, {})
        with self.assertRaisesRegex(PlanError, "unfinished"):
            self.run_plan(different)
        self.backend.no_recovery.clear()
        reboot = UpdateCoordinator(self.area, self.backend)
        self.assertEqual(reboot.resume().rollback, "restored")
        self.assertEqual(self.backend.live["basis"].data, "original+one")

    def test_restart_after_forward_mutation_reconciles_and_rolls_back(self):
        self.backend.interrupt = "forward", "basis"
        with self.assertRaises(Interruption):
            self.run_plan()
        self.assertTrue(self.backend.gated)
        reboot = UpdateCoordinator(self.area, self.backend)
        self.assertEqual(reboot.resume().rollback, "restored")
        self.assertIsNone(reboot.resume())
        self.assertEqual(self.backend.calls, [
            ("forward", "shared"), ("forward", "basis"), ("rollback", "basis"), ("rollback", "shared")
        ])

    def test_restart_does_not_repeat_committed_inverse_step(self):
        self.backend.failure = "module"
        self.backend.interrupt = "rollback", "basis"
        with self.assertRaises(Interruption):
            self.run_plan()
        self.assertTrue(self.backend.gated)
        self.assertEqual(UpdateCoordinator(self.area, self.backend).resume().rollback, "restored")
        self.assertEqual(self.backend.calls.count(("rollback", "basis")), 1)
        self.assertEqual(self.backend.calls[-1], ("rollback", "shared"))

    def test_restart_does_not_undo_committed_release(self):
        self.backend.interrupt_release = True
        with self.assertRaises(Interruption):
            self.run_plan()
        self.assertFalse(self.backend.gated)
        self.assertEqual(UpdateCoordinator(self.area, self.backend).resume().update, "succeeded")
        self.assertEqual(len(self.backend.calls), 3)

    def test_manual_return_preserves_confirmed_state_and_proposes_skip(self):
        a, b, c, d = (release("control", name, sequence) for sequence, name in enumerate("ABCD", 1))
        initial = self.old.copy()
        for version in (b, c):
            advance = build_plan(initial, {"control": (version,)}, {"control": version.version}, {})
            self.assertEqual(self.run_plan(advance).update, "succeeded")
            initial = advance.targets
        newer = replace(self.backend.live["control"], data="original+one",
                        settings="changed-setting", protection="revoked+deleted")
        self.backend.live["control"] = newer
        manual = build_plan(initial, {"control": (a,)}, {"control": "A"}, {}, manual_return="control")
        result = self.run_plan(manual)
        self.assertEqual(result.skip_proposal, ("control", "C"))
        self.assertEqual(self.backend.live["control"].confirmed_state, newer.confirmed_state)
        self.assertEqual(self.coordinator.rules("control"), VersionRules())
        with self.assertRaisesRegex(PlanError, "Missing rules approval"):
            self.coordinator.set_skipped("control", "C", True, "other")
        self.coordinator.set_skipped("control", "C", True, "admin")
        reboot = UpdateCoordinator(self.area, self.backend)
        rules = {"control": reboot.rules("control")}
        self.assertEqual(rules["control"].skipped, frozenset({"C"}))
        with self.assertRaisesRegex(PlanError, "restricted"):
            build_plan(manual.targets, {"control": (c, d)}, {"control": "C"}, rules)
        self.assertEqual(build_plan(manual.targets, {"control": (d,)}, {"control": "D"},
                                    rules).steps[0].after, d)
        self.backend.policies["control"] = VersionRules(pinned="A")
        with self.assertRaisesRegex(PlanError, "restricted"):
            build_plan(manual.targets, {"control": (d,)}, {"control": "D"},
                       {"control": reboot.rules("control")})
        self.assertEqual(self.backend.live["module"], observation(self.old["module"]))

    def test_manual_return_rejects_missing_evidence_before_a_change(self):
        old = self.old.copy()
        before = old["control"] = self.new["control"]
        self.backend.live["control"] = observation(before)
        manual = build_plan(old, {"control": (self.old["control"],)}, {"control": "A"}, {},
                            manual_return="control")
        for field in ("authorized", "bad_protection", "no_recovery", "blocked"):
            with self.subTest(field=field):
                original = getattr(self.backend, field)
                setattr(self.backend, field,
                        {"control", "control-A"} if isinstance(original, set) else not original)
                with self.assertRaises(PlanError):
                    self.run_plan(manual)
                setattr(self.backend, field, original)
                self.assertEqual(self.backend.live["control"], observation(before))
                self.assertFalse(self.backend.gated)

    def test_known_security_updates_remain_visible_during_pause_and_pin(self):
        current = self.old["control"]
        newest = replace(self.new["control"], security_fix=True)
        notices = known_updates(current, (current, newest),
                                VersionRules(frozenset({"B"}), paused=True, pinned="A"))
        self.assertEqual(len(notices), 1)
        self.assertTrue(notices[0].release.security_fix)
        self.assertEqual(notices[0].restrictions, ("paused", "skipped", "pinned"))

    def test_active_plan_packages_are_protected_until_verified_release(self):
        self.backend.failure = "module"
        self.backend.no_recovery.add("basis")
        self.assertEqual(self.run_plan().rollback, "blocked")
        now = datetime.now(timezone.utc)
        policy = resolve_retention(RetentionPolicy(predecessors=0), {})
        packages = (
            Package("shared", "shared-C", now, installed=True, usage_known=True),
            Package("shared", "shared-A", now - timedelta(days=1), usage_known=True),
            Package("shared", "shared-B", now - timedelta(days=1), usage_known=True),
            Package("shared", "other", None, usage_known=True),
        )
        cache = FakeCache(packages, {"shared": policy})
        self.assertEqual(self.coordinator.prune_packages(cache, "admin", now=now), ("other",))
        self.backend.no_recovery.clear()
        self.assertEqual(self.run_plan().rollback, "restored")
        self.assertEqual(self.coordinator.prune_packages(cache, "admin", now=now), ("shared-A", "shared-B"))


class FakeCache:
    def __init__(self, entries, policies):
        self.entries = list(entries)
        self.policies = policies
        self.revision = 0

    def authorize_cleanup(self, approval):
        if approval != "admin":
            raise PlanError("Missing cache approval.")

    def snapshot(self):
        return CacheSnapshot(str(self.revision), tuple(self.entries), self.policies)

    def remove_if_current(self, package, revision):
        if revision != str(self.revision):
            return False
        self.entries = [item for item in self.entries if item.artifact != package.artifact]
        self.revision += 1
        return True


class PackageRetentionTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2030, 1, 1, tzinfo=timezone.utc)
        self.local = tuple(Package("one", name, self.now - timedelta(days=(4 - index) * 90),
                                   installed=name == "D", usage_known=True)
                           for index, name in enumerate("ABCD"))
        self.other = (
            Package("two", "E", self.now, installed=True, usage_known=True),
            Package("two", "F", self.now - timedelta(days=500), usage_known=True),
        )

    def test_default_preserves_two_predecessors_without_expiry_and_refreshes_inheritance(self):
        policy = RetentionPolicy()
        defaults = resolve_retention(policy, {})
        override = resolve_retention(policy, {"predecessors": 0, "automatic": False})
        snapshot = CacheSnapshot("original", self.local + self.other,
                                 {"one": defaults, "two": override})
        self.assertEqual([item.artifact for item in removable(snapshot, now=self.now)], ["A"])
        changed = RetentionPolicy(predecessors=1, days=30)
        retained = resolve_retention(changed, {"predecessors": 0, "automatic": False})
        self.assertEqual((retained.policy.predecessors, retained.policy.days, retained.policy.automatic),
                         (0, 30, False))
        self.assertEqual(retained.sources, {"predecessors": "instance", "days": "installation",
                                           "automatic": "instance"})
        inherit = resolve_retention(changed, {})
        self.assertEqual(inherit.policy, changed)
        self.assertEqual(set(inherit.sources.values()), {"installation"})
        indefinite = resolve_retention(changed, {"days": None})
        self.assertIsNone(indefinite.policy.days)
        self.assertEqual(indefinite.sources["days"], "instance")

    def test_marking_and_each_rollback_reference_protect_an_older_package(self):
        policy = {"one": resolve_retention(RetentionPolicy(), {})}
        cache = FakeCache((replace(self.local[0], marked=True,
                                   required_by=frozenset({"first", "second"})), *self.local[1:]), policy)
        self.assertEqual(prune(cache, "admin", now=self.now), ())
        cache.entries[0] = replace(cache.entries[0], marked=False, required_by=frozenset({"second"}))
        self.assertEqual(prune(cache, "admin", now=self.now), ())
        cache.entries[0] = replace(cache.entries[0], marked=True, required_by=frozenset())
        self.assertEqual(prune(cache, "admin", now=self.now), ())
        cache.entries[0] = replace(cache.entries[0], marked=False, usage_known=False)
        self.assertEqual(prune(cache, "admin", now=self.now), ())
        cache.entries[0] = replace(cache.entries[0], usage_known=True)
        self.assertEqual(prune(cache, "admin", now=self.now), ("A",))

    def test_removal_rechecks_protection_and_uses_a_generation_bound_delete(self):
        class ChangingCache(FakeCache):
            def authorize_cleanup(self, approval):
                super().authorize_cleanup(approval)
                self.revision += 1
                if self.revision == 2:
                    self.entries[0] = replace(self.entries[0], marked=True)

            def remove_if_current(self, package, revision):
                raise AssertionError("Newly protected package reached deletion")

        policy = {"one": resolve_retention(RetentionPolicy(), {})}
        cache = ChangingCache(self.local, policy)
        self.assertEqual(prune(cache, "admin", now=self.now), ())
        self.assertTrue(cache.entries[0].marked)
