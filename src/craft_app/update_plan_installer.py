"""Connect update plans to offline installer roots used for probe exercises."""

from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Callable, Mapping

from . import installer
from .update_plan import Observation, PlanError, VersionRules
from .update_plan_cache import FilePackageCache
from .update_plan_packages import WheelBundle


class StoppedProbeBackend:
    """Operate only on dedicated, stopped probe roots with exclusive ownership.

    Each root is one installed bundle. The installer does not provide the
    application-level write gate or recovery evidence needed for live data.
    """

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
        if not state["probe"]:
            raise PlanError("The offline adapter requires a synthetic installer probe.")
        return root, state

    def observe(self, instance):
        root, state = self._installed(instance)
        record = state["current"]
        slot = installer._slot(root, record["slot"])
        receipt = installer.read(slot / "receipt.json")
        generation = f"{self.owners[instance]}:{state['generation']}"
        return Observation(installer._digest(receipt["manifest"]), generation,
                           str(record["config"]["schema"]), installer._digest(record["config"]),
                           "empty-probe", "loopback-probe")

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
                self._installed(instance)
                if installer._running(root) or (root / "request.json").exists():
                    raise PlanError(f"Stop and reconcile the existing probe for {instance}.")
            self._stack = stack.pop_all()
            self._held = plan.key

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
                installer._control(root, args, supervisor)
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
