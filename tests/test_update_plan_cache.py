from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import shutil
import socket
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from craft_app import installer
from craft_app.update_plan import PlanError, Release, UpdateCoordinator, VersionRules, build_plan
from craft_app.update_plan_cache import FilePackageCache
from craft_app.update_plan_installer import StoppedProbeBackend
from craft_app.update_plan_packages import (
    CacheSnapshot, Package, RetentionPolicy, resolve_retention, select_bundle,
)
import test_update_plan_installer as probe


class CacheAuthority:
    def __init__(self):
        self.packages = []
        self.allowed = set()
        self.default = RetentionPolicy()
        self.overrides = {}
        self.approved = True
        self.before_pin = lambda: None

    @contextmanager
    def pin(self, approval):
        self.before_pin()
        if not self.approved or approval != "cleanup":
            raise PlanError("Cleanup approval changed.")
        policies = {p.instance: resolve_retention(self.default, self.overrides.get(p.instance, {}))
                    for p in self.packages}
        yield CacheSnapshot("synthetic", tuple(self.packages), policies)


class FileCacheTests(unittest.TestCase):
    install = probe.InstallerPlanTests.install

    def setUp(self):
        handle = tempfile.TemporaryDirectory(prefix=f"w1-cache-{uuid4().hex[:8]}-")
        self.area = Path(handle.name).resolve()
        self.assertEqual(list(self.area.iterdir()), [])

        def cleanup():
            handle.cleanup()
            self.assertFalse(self.area.exists())

        self.addCleanup(cleanup)
        self.now = datetime(2030, 1, 1, tzinfo=timezone.utc)
        self.cache_dir = self.area / "cache"
        self.cache_dir.mkdir(mode=0o700)
        self.plan_dir = self.area / "plan"
        self.plan_dir.mkdir(mode=0o700)
        self.authority = CacheAuthority()
        self.cache = self.open_cache()
        self.bundles = [probe.make_bundle(self.area / f"source-{i}", f"{i}.0")
                        for i in range(1, 5)]
        self.artifacts = [bundle.artifact for bundle in self.bundles]
        self.authority.allowed.update(self.artifacts)
        self.cached = [self.cache.store(bundle) for bundle in self.bundles]
        self.assertEqual(self.cache.store(self.bundles[0]), self.cached[0])
        self.authority.packages = [
            Package("first", artifact, self.now - timedelta(days=(4 - i) * 365),
                    installed=i == 3, usage_known=True)
            for i, artifact in enumerate(self.artifacts)
        ]

    def open_cache(self, upstream=None):
        return FilePackageCache(self.cache_dir, allows_artifact=self.authority.allowed.__contains__,
                                pinned_usage=self.authority.pin, upstream=upstream)

    def prune(self):
        return UpdateCoordinator(self.plan_dir, None).prune_packages(
            self.cache, "cleanup", now=self.now)

    def test_shared_usage_marks_and_policy_inheritance_after_reopen(self):
        a, b, c, d = self.artifacts
        first = self.authority.packages[0]
        self.authority.packages[0] = replace(first, marked=True)
        self.assertEqual(self.prune(), ())
        first = replace(first, required_by=frozenset({"first-return"}))
        second = Package("second", a, None, required_by=frozenset({"second-return"}),
                         usage_known=True)
        self.authority.packages[0] = first
        self.authority.packages.extend([second, Package("second", d, self.now,
                                                        installed=True, usage_known=True)])
        self.assertEqual(self.prune(), ())
        self.authority.packages[0] = replace(first, required_by=frozenset())
        self.assertEqual(self.prune(), ())
        self.authority.packages[-2] = replace(second, required_by=frozenset())
        self.authority.overrides["second"] = {"automatic": False, "predecessors": 0}
        self.assertEqual(self.prune(), ())
        self.authority.default = RetentionPolicy(predecessors=1)
        self.assertEqual(self.prune(), (b,))
        with self.authority.pin("cleanup") as usage:
            self.assertEqual(usage.policies["second"].sources["predecessors"], "instance")
        del self.authority.overrides["second"]
        with self.authority.pin("cleanup") as usage:
            self.assertEqual(usage.policies["second"].policy.predecessors, 1)
            self.assertEqual(usage.policies["second"].sources["predecessors"], "installation")
        self.cache = self.open_cache()
        self.assertEqual(self.prune(), (a,))
        self.assertEqual(select_bundle(self.cache, c), self.cached[2])

    def test_interruption_rechecks_approval_and_binding_before_resuming(self):
        a, b, _, _ = self.artifacts
        original = self.cached[0].wheelhouse
        moved = self.cache_dir / "outside-inventory"
        unlink = Path.unlink
        original.rename(moved)
        shutil.copytree(moved, original)
        self.assertEqual(self.prune(), ())
        self.assertTrue(self.cached[0].manifest.exists())
        shutil.rmtree(original)
        moved.rename(original)

        calls = 0

        def interrupt(path, *args, **kwargs):
            nonlocal calls
            if path.parent == original:
                calls += 1
                if calls == 2:
                    raise OSError("synthetic interruption")
            return unlink(path, *args, **kwargs)

        with patch.object(Path, "unlink", interrupt):
            with self.assertRaisesRegex(OSError, "synthetic interruption"):
                self.prune()
        self.assertEqual(len(list(original.iterdir())), 2)
        self.cache = self.open_cache()
        with self.assertRaisesRegex(PlanError, "removal is pending"):
            select_bundle(self.cache, a)
        self.authority.approved = False
        with self.assertRaisesRegex(PlanError, "approval changed"):
            self.prune()
        self.assertEqual(len(list(original.iterdir())), 2)
        first = self.authority.packages[0]
        self.authority.approved = True
        self.authority.packages[0] = replace(first, marked=True)
        self.assertEqual(self.prune(), ())
        self.authority.packages[0] = first
        unknown = original / "foreign.txt"
        unknown.write_text("synthetic foreign file", encoding="ascii")
        self.assertEqual(self.prune(), ())
        self.assertTrue(unknown.exists())
        unknown.unlink()
        self.authority.default = RetentionPolicy(predecessors=1)
        pins = 0

        def revoke_between_candidates():
            nonlocal pins
            pins += 1
            if pins == 3:
                self.authority.approved = False

        self.authority.before_pin = revoke_between_candidates
        with self.assertRaisesRegex(PlanError, "approval changed"):
            self.prune()
        self.assertFalse(original.exists())
        self.assertEqual(select_bundle(self.cache, b), self.cached[1])

    def test_explicit_replenishment_and_current_admission(self):
        a = self.artifacts[0]
        self.assertEqual(self.prune(), (a,))
        source = probe.BundleRepository(self.bundles[0])
        self.cache = self.open_cache(source)
        with self.assertRaisesRegex(PlanError, "unavailable offline"):
            select_bundle(self.cache, a)
        with self.assertRaisesRegex(PlanError, "source is restricted"):
            select_bundle(self.cache, a, download_from="other-source")
        self.assertEqual(source.requests, [])
        restored = select_bundle(self.cache, a, download_from="approved-source")
        self.assertNotEqual(restored.wheelhouse, source.bundle.wheelhouse)
        self.assertEqual(source.requests, [(a, "approved-source")])
        self.assertEqual(select_bundle(self.cache, a), restored)
        wheel = next(restored.wheelhouse.glob("*.whl"))
        wheel.write_bytes(b"synthetic tampering")
        with self.assertRaisesRegex(PlanError, "binding changed"):
            select_bundle(self.cache, a, download_from="approved-source")
        self.assertEqual(len(source.requests), 1)
        self.authority.allowed.remove(a)
        with self.assertRaisesRegex(PlanError, "package is restricted"):
            select_bundle(self.cache, a)

    def test_real_installer_returns_from_retained_predecessor(self):
        releases = [Release(f"{i}.0", artifact, sequence=i)
                    for i, artifact in enumerate(self.artifacts, 1)]
        a, b, c, d = self.cached
        with socket.socket() as reservation, socket.socket() as control:
            reservation.bind(("127.0.0.1", 0))
            control.bind(("127.0.0.1", 0))
            root, endpoint = self.install("first", a, reservation)
            unchanged, other_endpoint = self.install("control", d, control)

        def authorize(expected, approval):
            if expected != approval:
                raise PlanError("Approval mismatch.")

        def allow_artifact(instance, artifact):
            if not self.cache.allows_artifact(artifact):
                raise PlanError("Restricted probe package.")

        roots = {"first": root, "control": unchanged}
        with StoppedProbeBackend(roots, self.cache, authorize=authorize, allow_artifact=allow_artifact,
                                 rules=lambda _: VersionRules(), authorize_rules=authorize) as backend:
            coordinator = UpdateCoordinator(self.plan_dir, backend)
            baseline = {name: backend.observe(name) for name in roots}
            control_release = releases[-1]
            for before, after in zip(releases, releases[1:]):
                current = {"first": before, "control": control_release}
                plan = build_plan(current, {"first": (after,)}, {"first": after.version}, {})
                self.assertEqual(coordinator.execute(plan, plan.fingerprint).update, "succeeded")
                self.assertEqual(backend.observe("first").release, after.artifact)
            self.authority.packages.append(Package("control", d.artifact, self.now,
                                                   installed=True, usage_known=True))
            before = {"first": releases[-1], "control": control_release}
            interrupted = build_plan(before, {"first": (releases[0],)}, {"first": "1.0"}, {},
                                     manual_return="first")
            with patch.object(coordinator, "_forward", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    coordinator.execute(interrupted, interrupted.fingerprint)
            restarted = UpdateCoordinator(self.plan_dir, backend)
            self.assertEqual(restarted.prune_packages(self.cache, "cleanup", now=self.now), ())
            recovered = restarted.resume()
            self.assertEqual((recovered.update, recovered.rollback), ("failed", "restored"))
            self.assertEqual(coordinator.prune_packages(self.cache, "cleanup", now=self.now),
                             (a.artifact,))
            self.assertEqual(select_bundle(self.cache, c.artifact), c)
            plan = build_plan(before, {"first": (releases[1],)}, {"first": "2.0"}, {},
                              manual_return="first")
            with patch.object(self.cache, "fetch", side_effect=AssertionError("network source used")):
                self.assertEqual(select_bundle(self.cache, b.artifact), b)
                result = coordinator.execute(plan, plan.fingerprint)
            self.assertEqual(result.update, "succeeded")
            self.assertEqual(result.skip_proposal, ("first", "4.0"))
            self.assertNotIn("4.0", coordinator.rules("first").skipped)
            coordinator.set_skipped("first", "4.0", True, "first")
            self.assertIn("4.0", UpdateCoordinator(self.plan_dir, backend).rules("first").skipped)
            self.assertEqual(backend.observe("first").release, b.artifact)
            self.assertEqual(backend.observe("first").confirmed_state, baseline["first"].confirmed_state)

            forward = build_plan({"first": releases[1], "control": control_release},
                                 {"first": (releases[2],)}, {"first": "3.0"}, {})
            verify = backend.verify

            def reject_after_switch(plan, versions):
                if versions["first"] == releases[2]:
                    self.assertEqual(backend.observe("first").release, c.artifact)
                    raise PlanError("Synthetic failure after the installer switch.")
                verify(plan, versions)

            with patch.object(backend, "verify", reject_after_switch):
                failed = coordinator.execute(forward, forward.fingerprint)
            self.assertEqual((failed.update, failed.rollback), ("failed", "restored"))
            self.assertEqual(failed.error, "Synthetic failure after the installer switch.")
            self.assertEqual(backend.observe("first").release, b.artifact)
            self.assertEqual(backend.observe("first").confirmed_state, baseline["first"].confirmed_state)
            self.assertEqual(backend.observe("control"), baseline["control"])
            for name in roots:
                self.assertFalse(installer._running(roots[name]))
        for address in (endpoint, other_endpoint):
            with socket.socket() as client:
                self.assertNotEqual(client.connect_ex(address), 0)
