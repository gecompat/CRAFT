"""Connect update plans to operator-controlled installer roots."""

from contextlib import ExitStack, closing, contextmanager
import ast
from dataclasses import asdict
import os
from pathlib import Path
import sqlite3
from types import SimpleNamespace
from typing import Callable, Mapping
from zipfile import ZipFile

from . import installer
from ._installer_uninstall import _identity, _mounts, _slot as verify_slot
from .update_plan import Observation, PlanError, VersionRules
from .update_plan_cache import FilePackageCache
from .update_plan_packages import WheelBundle


class _InstallerPlanBackend:
    def __init__(
        self,
        roots: Mapping[str, Path],
        bundles: Mapping[str, WheelBundle] | FilePackageCache,
        *,
        authorize: Callable[[str, str], None],
        allow_artifact: Callable[[str, str], None],
        rules: Callable[[str], VersionRules],
        authorize_rules: Callable[[str, str], None],
    ):
        self.roots = {name: installer._root(Path(path), False) for name, path in roots.items()}
        if len(set(self.roots.values())) != len(self.roots):
            raise PlanError("Each managed probe must have a separate installer root.")
        self.owners = {name: installer.read(root / "installation.json")["craft"]
                       for name, root in self.roots.items()}
        self.bundles = bundles
        self._authorize = authorize
        self._allow_artifact = allow_artifact
        self._rules = rules
        self._authorize_rules = authorize_rules
        self._stack = None
        self._held = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        if self._stack is not None:
            self._stack.close()
            self._stack = None
            self._held = None

    def authorize(self, plan, approval):
        self._authorize(plan.fingerprint, approval)

    def version_rules(self, instance):
        return self._rules(instance)

    def authorize_version_rules(self, instance, approval):
        self._authorize_rules(instance, approval)

    def _installed(self, instance):
        try:
            root = installer._root(self.roots[instance], False)
        except installer.InstallationError as exc:
            raise PlanError(f"{instance}: {exc}") from None
        if installer.read(root / "installation.json")["craft"] != self.owners[instance]:
            raise PlanError(f"The installer root identity changed for {instance}.")
        state = installer._state(root)
        self._validate_installation(instance, root, state)
        return root, state

    def observe(self, instance):
        root, state = self._installed(instance)
        record = state["current"]
        slot = installer._slot(root, record["slot"])
        receipt = installer.read(slot / "receipt.json")
        generation = f"{self.owners[instance]}:{state['generation']}"
        return Observation(installer._digest(receipt["manifest"]), generation,
                           str(record["config"]["schema"]), installer._digest(record["config"]),
                           *self._markers())

    @contextmanager
    def _bundle(self, instance, target):
        self._allow_artifact(instance, target.artifact)
        if isinstance(self.bundles, FilePackageCache):
            with self.bundles.borrow(target.artifact) as bundle:
                self._allow_artifact(instance, target.artifact)
                yield bundle
            return
        bundle = self.bundles.get(target.artifact)
        if bundle is None or bundle.artifact != target.artifact:
            raise PlanError(f"The approved offline package is missing for {instance}.")
        bundle.check()
        yield bundle

    def check(self, step, current, target, *, mode, operation, origin):
        if current != self.observe(step.instance):
            raise PlanError(f"The confirmed probe generation changed for {step.instance}.")
        with self._bundle(step.instance, target):
            pass

    def quiesce(self, plan):
        if self._held == plan.key:
            return
        if self._stack is not None:
            raise PlanError("Another probe plan owns the installer locks.")
        with ExitStack() as stack:
            for instance, _ in plan.baseline:
                root, _ = self._installed(instance)
                existing = "locks" in installer.read(root / "installation.json")
                stack.enter_context(installer._lock(root / "control.lock", existing=existing))
                _, state = self._installed(instance)
                self._confirm_control(plan, instance, root, state)
            self._stack = stack.pop_all()
            self._held = plan.key

    def _confirm_control(self, plan, instance, root, state):
        if installer._running(root) or (root / "request.json").exists():
            raise PlanError(f"Stop and reconcile the existing probe for {instance}.")

    def _control(self, root, args, supervisor):
        installer._control(root, args, supervisor)

    def switch(self, step, current, target, *, mode, operation, origin):
        if self._held != operation.partition(":")[0]:
            raise PlanError("The installer probe locks are missing.")
        root, _ = self._installed(step.instance)
        with self._bundle(step.instance, target) as bundle:
            if current != self.observe(step.instance):
                raise PlanError(f"The confirmed probe generation changed for {step.instance}.")
            args = SimpleNamespace(action="update", root=root, wheelhouse=bundle.wheelhouse,
                                   manifest=bundle.manifest, config=None, confirm_proxy=False)
            supervisor = installer.Supervisor(root)
            try:
                self._control(root, args, supervisor)
            except installer.InstallationError:
                raise PlanError(f"The installer could not switch the probe for {step.instance}.") from None
            finally:
                supervisor.close()

    def effect(self, step, current, origin, operation):
        if current.confirmed_state != origin.confirmed_state or current.schema != origin.schema:
            return "unknown"
        identity, _, current_number = current.generation.partition(":")
        previous_identity, _, previous_number = origin.generation.partition(":")
        if identity != previous_identity or not (current_number.isdecimal() and previous_number.isdecimal()):
            return "unknown"
        generations = int(current_number) - int(previous_number)
        if generations == 0 and current == origin:
            return "untouched"
        if generations == 1 and current.release == step.after.artifact:
            return "requires-rollback"
        if generations == 2 and current.release == step.before.artifact:
            return "restored"
        return "unknown"

    def verify(self, plan, versions):
        if self._held != plan.key:
            raise PlanError("The installer probe locks are missing.")
        affected = {step.instance for step in plan.steps}
        for instance, release in versions.items():
            root, state = self._installed(instance)
            if self.observe(instance).release != release.artifact:
                raise PlanError(f"The approved probe package is absent for {instance}.")
            if instance not in affected:
                continue
            self._allow_artifact(instance, release.artifact)
            self._health(root, state)

    @staticmethod
    def _health(root, state):
        installer._collect(root)
        supervisor = installer.Supervisor(root)
        try:
            supervisor.load(state)
        finally:
            supervisor.close()
            (root / "worker.json").unlink(missing_ok=True)

    def release(self, plan, versions):
        self.quiesce(plan)
        self.verify(plan, versions)
        self.close()


class StoppedProbeBackend(_InstallerPlanBackend):
    """Operate on dedicated, stopped synthetic installer probes."""

    def _validate_installation(self, instance, root, state):
        if not state["probe"]:
            raise PlanError("The offline adapter requires a synthetic installer probe.")

    def _markers(self):
        return "empty-probe", "loopback-probe"


class InstalledReleaseBackend(_InstallerPlanBackend):
    """Switch one installer bundle under its live SQL maintenance gate."""

    def __init__(self, instance, root, cache, catalog, authority, *,
                 qualifies, authorize, rules, authorize_rules, live_supervisor=False):
        if (not isinstance(cache, FilePackageCache) or catalog._runtime != "catalog"
                or catalog._gate is None or authority._runtime != "authority"
                or catalog._identity == authority._identity or not callable(qualifies)):
            raise PlanError("Use a verified SQL installation and its private release cache.")
        self.instance = instance
        self.catalog, self.authority = catalog, authority
        self.gate = catalog._gate
        self.effects = self.gate.path.with_name(self.gate.path.name + ".packages")
        self.qualifies = qualifies
        self.live_supervisor = live_supervisor
        self._supervision = None
        self._supervisor_binding = None
        super().__init__({instance: root}, cache, authorize=authorize,
                         allow_artifact=self._approved, rules=rules, authorize_rules=authorize_rules)
        root = self.roots[instance]
        if (self.gate.path.is_relative_to(root) or cache.directory.is_relative_to(root)
                or root.is_relative_to(cache.directory)):
            raise PlanError("Keep the maintenance gate and release cache outside the installer root.")
        self._installed(instance)

    def _validate_installation(self, instance, root, state):
        if state["probe"]:
            raise PlanError("Use the existing synthetic probe backend for probe roots.")
        if self.live_supervisor and "knowledge" in state["current"]["config"].get("modules", ()):
            raise PlanError("Sealed SQL portal readiness requires a base portal without Knowledge enabled.")
        expected = {"CRAFT_MAINTENANCE_GATE": str(self.gate.path),
                    "CRAFT_DB": self.catalog._database, "CRAFT_DB_ID": self.catalog._identity,
                    "CRAFT_AUTH_DB": self.authority._database, "CRAFT_AUTH_DB_ID": self.authority._identity}
        if any(os.environ.get(key) != value for key, value in expected.items()):
            raise PlanError("The application environment does not match the gated SQL installation.")

    def _markers(self):
        # LiveMaintenanceBackend pins the actual SQL state. The installer
        # observation binds the software slot to those same two stores.
        return self.catalog._identity, self.authority._identity

    def _approved(self, instance, artifact):
        settings = self.observe(instance).settings
        if self.qualifies(artifact, settings) is not True:
            raise PlanError("No compatible, gate-aware release is approved for the current settings.")

    @contextmanager
    def _bundle(self, instance, target):
        with super()._bundle(instance, target) as bundle:
            if self.live_supervisor:
                manifest = installer.read(bundle.manifest)
                name, = (name for name in manifest["wheels"] if name.startswith("craft_evidence-"))
                with ZipFile(bundle.wheelhouse / name) as wheel:
                    entry = wheel.getinfo("craft_app/__main__.py")
                    if entry.file_size > 256 * 1024:
                        raise PlanError("The approved bundle's sealed SQL readiness could not be verified.")
                    module = ast.parse(wheel.read(entry))
                declarations = [item.value for item in module.body if isinstance(item, ast.Assign)
                                and any(isinstance(name, ast.Name) and name.id == "MAINTENANCE_READINESS"
                                        for name in item.targets)]
                if (len(declarations) != 1 or not isinstance(declarations[0], ast.Constant)
                        or declarations[0].value != "sealed-sql-v1"):
                    raise PlanError("The target and return bundles must support sealed SQL readiness.")
            yield bundle

    def _verify_slot(self, instance):
        root, state = self._installed(instance)
        slot = installer._slot(root, state["current"]["slot"])
        verify_slot(root, slot, installer.read(root / "installation.json"), _mounts())

    @contextmanager
    def _effect_log(self, *, write=False):
        path = self.effects
        try:
            if write:
                try:
                    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
                except FileExistsError:
                    pass
            info = path.lstat()
        except FileNotFoundError:
            yield None
            return
        if (_identity(info)[0] != "file"
                or os.name == "posix" and (info.st_mode & 0o077 or info.st_uid != os.geteuid())):
            raise PlanError("Use private local storage for the installer operation receipts.")
        pending = path.with_name(path.name + "-journal")
        if (pending.exists() or pending.is_symlink()) and _identity(pending.lstat())[0] != "file":
            raise PlanError("The installer operation receipt journal is unavailable.")
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=5)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            if db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                raise PlanError("Use rollback journaling for installer operation receipts.")
            if write:
                db.execute("""
                    CREATE TABLE IF NOT EXISTS operations (
                        owner TEXT NOT NULL, operation TEXT NOT NULL, mode TEXT NOT NULL,
                        before TEXT NOT NULL, target TEXT NOT NULL, after TEXT,
                        PRIMARY KEY (owner, operation, mode)
                    )
                """)
                db.execute("""
                    CREATE TABLE IF NOT EXISTS supervision (
                        owner TEXT NOT NULL, plan TEXT NOT NULL, mode TEXT NOT NULL, binding TEXT,
                        PRIMARY KEY (owner, plan)
                    )
                """)
            yield db

    def _receipt(self, db, operation, mode):
        return db.execute("SELECT before, target, after FROM operations "
                          "WHERE owner=? AND operation=? AND mode=?",
                          (self.owners[self.instance], operation, mode)).fetchone()

    def effect(self, step, current, origin, operation):
        with self._sealed(operation.partition(":")[0]), self._effect_log() as db:
            forward = self._receipt(db, operation, "forward") if db is not None else None
            rollback = self._receipt(db, operation, "rollback") if db is not None else None
        if current == origin and not (rollback or forward and forward[2] is not None):
            return "untouched"
        origin_digest = installer._digest(asdict(origin))
        current_digest = installer._digest(asdict(current))
        if not forward or forward[:2] != (origin_digest, step.after.artifact) or not forward[2]:
            return "unknown"
        if current.release == step.after.artifact and current_digest == forward[2] and not (
                rollback and rollback[2]):
            return "requires-rollback"
        if (current.release == step.before.artifact
                and rollback == (forward[2], step.before.artifact, current_digest)):
            return "restored"
        return "unknown"

    def authorize(self, plan, approval):
        if tuple(name for name, _ in plan.baseline) != (self.instance,):
            raise PlanError("Use one installed bundle per live installer plan.")
        super().authorize(plan, approval)

    @contextmanager
    def _sealed(self, key, fingerprint=None):
        with self.gate._held(key, fingerprint) as observations:
            if (not observations or set(observations) != {self.instance}
                    or observations[self.instance]["catalog"] != self.catalog._identity
                    or observations[self.instance]["authority"] != self.authority._identity):
                raise PlanError("The installed release requires its sealed SQL maintenance boundary.")
            yield

    def quiesce(self, plan):
        with self._sealed(plan.key, plan.fingerprint):
            owner = self.owners[self.instance]
            mode = "live" if self.live_supervisor else "stopped"
            binding = installer._plan_binding(self.gate) if self.live_supervisor else None
            with self._effect_log(write=True) as db:
                row = db.execute("SELECT mode, binding FROM supervision WHERE owner=? AND plan=?",
                                 (owner, plan.key)).fetchone()
                if row is None:
                    prior = db.execute("SELECT 1 FROM operations WHERE owner=? AND instr(operation,?)=1",
                                       (owner, plan.key + ":")).fetchone()
                    if prior and self.live_supervisor:
                        raise PlanError("Resume the existing stopped-installer plan in its original mode.")
                    db.execute("INSERT INTO supervision VALUES (?,?,?,?)", (owner, plan.key, mode, binding))
                elif row != (mode, binding):
                    raise PlanError("Resume with the original supervision mode and SQL binding.")
            self._supervisor_binding = binding
            super().quiesce(plan)

    def _confirm_control(self, plan, instance, root, state):
        if not self.live_supervisor:
            return super()._confirm_control(plan, instance, root, state)
        if not installer._running(root) or (root / "request.json").exists():
            raise PlanError("Start or reconcile the designated SQL update supervisor before proceeding.")
        try:
            request = {"instance": instance, "key": plan.key, "fingerprint": plan.fingerprint,
                       "binding": self._supervisor_binding, "session": None}
            request["session"] = installer._send(root, "status", state, None, plan=request)
        except installer.InstallationError:
            raise PlanError("The designated SQL update supervisor could not be confirmed.") from None
        self._supervision = request

    def _live_control(self, root):
        if (self._held is None or self._supervision is None or not installer._running(root)
                or (root / "request.json").exists()
                or installer._plan_binding(self.gate) != self._supervision["binding"]):
            raise PlanError("The running SQL update supervisor could not be reconciled.")
        return self._supervision

    def _control(self, root, args, supervisor):
        if not self.live_supervisor:
            return super()._control(root, args, supervisor)
        installer._control(root, args, supervisor, plan=self._live_control(root))

    def _health(self, root, state):
        if not self.live_supervisor:
            return super()._health(root, state)
        try:
            installer._send(root, "status", state, None, plan=self._live_control(root))
        except installer.InstallationError:
            raise PlanError("The current SQL update supervisor could not be confirmed healthy.") from None

    def check(self, step, current, target, *, mode, operation, origin):
        self._verify_slot(step.instance)
        super().check(step, current, target, mode=mode, operation=operation, origin=origin)
        if mode == "prepare-rollback" and self._held == operation.partition(":")[0]:
            with self._sealed(self._held):
                self._health(*self._installed(step.instance))

    def switch(self, step, current, target, *, mode, operation, origin):
        key = operation.partition(":")[0]
        if self._held != key:
            raise PlanError("The installer control lock is required for a package switch.")
        with self._sealed(key):
            self._verify_slot(step.instance)
            before = installer._digest(asdict(current))
            expected = (before, target.artifact, None)
            owner = self.owners[step.instance]
            with self._effect_log(write=True) as db:
                prior = self._receipt(db, operation, mode)
                if prior is None:
                    db.execute("INSERT INTO operations VALUES (?,?,?,?,?,NULL)",
                               (owner, operation, mode, before, target.artifact))
                elif prior != expected:
                    raise PlanError("The installer operation receipt does not match the requested switch.")
            super().switch(step, current, target, mode=mode, operation=operation, origin=origin)
            after = self.observe(step.instance)
            if after.release != target.artifact or after.confirmed_state != current.confirmed_state:
                raise PlanError("The installed target could not be confirmed.")
            with self._effect_log(write=True) as db:
                if self._receipt(db, operation, mode) != expected:
                    raise PlanError("The installer operation receipt changed during the switch.")
                db.execute("UPDATE operations SET after=? WHERE owner=? AND operation=? AND mode=?",
                           (installer._digest(asdict(after)), owner, operation, mode))

    def verify(self, plan, versions):
        with self._sealed(plan.key, plan.fingerprint):
            self._verify_slot(self.instance)
            super().verify(plan, versions)

    def release(self, plan, versions):
        # Keep the control lock until the caller exits the backend context,
        # after the outer maintenance gate has durably reopened.
        self.verify(plan, versions)
