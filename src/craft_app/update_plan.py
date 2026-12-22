"""Plan and coordinate version switches through a trusted maintenance backend."""

from contextlib import closing
from dataclasses import asdict, dataclass, field
from hashlib import sha256
from itertools import count
from pathlib import Path
from typing import Mapping, Protocol
from uuid import uuid4
import heapq
import json
import os
import sqlite3

from .installer import _lock


class PlanError(Exception):
    """A plan cannot safely proceed."""


@dataclass(frozen=True)
class Requirement:
    instance: str
    versions: tuple[str, ...]


@dataclass(frozen=True)
class Release:
    version: str
    artifact: str
    requirements: tuple[Requirement, ...] = ()
    impact: str = ""
    sequence: int | None = None
    security_fix: bool = False


@dataclass(frozen=True)
class VersionRules:
    skipped: frozenset[str] = frozenset()
    paused: bool = False
    pinned: str | None = None

    def restrictions(self, current: Release, target: Release) -> tuple[str, ...]:
        if target == current:
            return ()
        conditions = ((self.paused, "paused"), (target.version in self.skipped, "skipped"),
                      (self.pinned not in (None, target.version), "pinned"))
        return tuple(reason for active, reason in conditions if active)

    def allows(self, current: Release, target: Release) -> bool:
        return not self.restrictions(current, target)


@dataclass(frozen=True)
class VersionNotice:
    release: Release
    restrictions: tuple[str, ...]


def known_updates(current: Release, catalog: tuple[Release, ...],
                  rules: VersionRules) -> tuple[VersionNotice, ...]:
    """Report newer known releases and their security flags without a source lookup."""
    return tuple(VersionNotice(release, rules.restrictions(current, release))
                 for release in catalog if _earlier(release, current))


@dataclass(frozen=True)
class Step:
    instance: str
    before: Release
    after: Release
    requested: bool


@dataclass(frozen=True)
class Plan:
    baseline: tuple[tuple[str, Release], ...]
    steps: tuple[Step, ...]
    manual_return: str | None = None
    key: str = field(default_factory=lambda: uuid4().hex)

    @property
    def fingerprint(self):
        return sha256(json.dumps(asdict(self), sort_keys=True).encode("ascii")).hexdigest()

    @property
    def targets(self):
        return dict(self.baseline) | {step.instance: step.after for step in self.steps}

    @classmethod
    def from_record(cls, record):
        def release(item):
            requirements = tuple(Requirement(req["instance"], tuple(req["versions"]))
                                 for req in item["requirements"])
            return Release(**(item | {"requirements": requirements}))

        baseline = tuple((name, release(item)) for name, item in record["baseline"])
        steps = tuple(Step(item["instance"], release(item["before"]), release(item["after"]),
                           item["requested"]) for item in record["steps"])
        return cls(baseline, steps, record["manual_return"], record["key"])


def _conflict(selection):
    for instance, release in selection.items():
        for requirement in release.requirements:
            dependency = selection.get(requirement.instance)
            if dependency is None or dependency.version not in requirement.versions:
                return instance, requirement.instance
    return None


def _earlier(source, target):
    return (type(source.sequence) is int and type(target.sequence) is int
            and target.sequence < source.sequence)


def build_plan(
    installed: Mapping[str, Release],
    catalog: Mapping[str, tuple[Release, ...]],
    requested: Mapping[str, str],
    rules: Mapping[str, VersionRules],
    *,
    manual_return: str | None = None,
) -> Plan:
    """Resolve a connected set of changes using only supplied package metadata.

    Catalog order breaks ties between otherwise equivalent choices. Explicit
    requests name exact versions. Each requirement lists compatible versions
    for one managed instance.
    """
    if not requested or requested.keys() - installed.keys():
        raise PlanError("Select an installed instance and a target version.")
    if manual_return is not None and set(requested) != {manual_return}:
        raise PlanError("Select one instance for a manual return.")
    installed = dict(sorted(installed.items()))
    if _conflict(installed):
        raise PlanError("The installed dependency set could not be verified.")

    options = {}
    for instance, source in installed.items():
        releases = (source, *catalog.get(instance, ()))
        by_version = {source.version: source}
        for release in releases:
            if by_version.setdefault(release.version, release) != release:
                raise PlanError(f"Conflicting package identities for {instance}.")
        options[instance] = tuple(
            release for release in by_version.values()
            if rules.get(instance, VersionRules()).allows(source, release)
            and (manual_return is not None or not _earlier(source, release))
        )

    initial = installed.copy()
    for instance, version in requested.items():
        choices = [item for item in options[instance] if item.version == version]
        if not choices:
            raise PlanError(f"The requested package for {instance} is unavailable or restricted.")
        initial[instance] = choices[0]
    if manual_return is not None and not _earlier(
        installed[manual_return], initial[manual_return]
    ):
        raise PlanError("The selected package is not a verified earlier version.")

    # Only change an endpoint of an unsatisfied requirement. Retain the package
    # selections already considered, including paths that traverse cycles.
    pending = []
    visited = set()
    order = count()

    def queue(selection):
        key = tuple(selection.values())
        if key not in visited:
            visited.add(key)
            changes = sum(selection[name] != current for name, current in installed.items())
            heapq.heappush(pending, (changes, next(order), selection))

    queue(initial)
    conflict = None
    while pending:
        _, _, selection = heapq.heappop(pending)
        conflict = _conflict(selection)
        if conflict is None:
            changed = {name for name in installed if selection[name] != installed[name]}
            if not changed:
                raise PlanError("The selected versions are already installed.")
            steps = []
            remaining = changed.copy()
            while remaining:
                ready = [name for name in sorted(remaining) if not any(
                    req.instance in remaining for req in selection[name].requirements
                )]
                if not ready:
                    break
                for name in ready:
                    steps.append(Step(name, installed[name], selection[name], name in requested))
                    remaining.remove(name)
            if not remaining:
                return Plan(tuple(installed.items()), tuple(steps), manual_return)
            continue
        for instance in conflict:
            if instance not in requested:
                for release in options.get(instance, ()):
                    queue(selection | {instance: release})
    if conflict:
        raise PlanError(f"No compatible allowed package set for {' and '.join(conflict)}.")
    raise PlanError("The package changes have a dependency cycle.")


@dataclass(frozen=True)
class Observation:
    release: str
    generation: str
    schema: str
    settings: str
    data: str
    protection: str

    @property
    def confirmed_state(self):
        return self.settings, self.data, self.protection


class MaintenanceBackend(Protocol):
    """Trusted adapter for protection, persistence, inventory and health checks."""

    def authorize(self, plan: Plan, approval: str) -> None: ...

    def version_rules(self, instance: str) -> VersionRules: ...

    def observe(self, instance: str) -> Observation: ...

    def check(self, step: Step, current: Observation, target: Release, *,
              mode: str, operation: str, origin: Observation) -> None: ...

    def quiesce(self, plan: Plan) -> None: ...

    def switch(self, step: Step, current: Observation, target: Release, *,
               mode: str, operation: str, origin: Observation) -> None: ...

    def effect(self, step: Step, current: Observation, origin: Observation,
               operation: str) -> str: ...

    def verify(self, plan: Plan, versions: Mapping[str, Release]) -> None: ...

    def release(self, plan: Plan, versions: Mapping[str, Release]) -> None: ...

    def authorize_version_rules(self, instance: str, approval: str) -> None: ...


@dataclass(frozen=True)
class Result:
    update: str
    rollback: str
    error: str | None = None
    skip_proposal: tuple[str, str] | None = None
    rollback_error: str | None = None


class UpdateCoordinator:
    """Execute one approved plan at a time in a dedicated maintenance directory."""

    def __init__(self, directory: Path, backend: MaintenanceBackend):
        directory = Path(directory)
        if (directory.absolute() != directory.resolve() or not directory.is_dir()
                or os.name == "posix" and (
                    directory.stat().st_mode & 0o077 or directory.stat().st_uid != os.geteuid()
                )):
            raise PlanError("Use a private maintenance directory without links.")
        self.directory = directory.resolve()
        self.backend = backend

    def _open(self):
        path = self.directory / "update-plans.sqlite3"
        if path.resolve() != path:
            raise PlanError("The maintenance database must be local and without links.")
        descriptor = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(descriptor)
        connection = sqlite3.connect(path)
        try:
            # FULL synchronous rollback journaling makes each step marker durable.
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("""
                CREATE TABLE IF NOT EXISTS runs (
                    id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, state TEXT NOT NULL,
                    finished INTEGER NOT NULL
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS skips (
                    instance TEXT NOT NULL, version TEXT NOT NULL, PRIMARY KEY (instance, version)
                )
            """)
            return connection
        except BaseException:
            connection.close()
            raise

    def _save(self, db, plan, run):
        with db:
            db.execute("""
                INSERT INTO runs (id, fingerprint, state, finished) VALUES (?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET state = excluded.state, finished = excluded.finished
            """, (plan.key, plan.fingerprint, json.dumps(run), run["phase"] == "done"))

    def _run(self, db, plan):
        row = db.execute("SELECT fingerprint, state, finished FROM runs WHERE id = ?",
                         (plan.key,)).fetchone()
        if row is None:
            return None
        if row[0] != plan.fingerprint:
            raise PlanError("The proposed plan differs from the recorded plan.")
        run = json.loads(row[1])
        expected = [step.instance for step in plan.steps]
        if (not isinstance(run, dict)
                or set(run) != {"plan", "phase", "started", "completed", "restored", "failure", "artifacts"}
                or run["phase"] not in {"forward", "rollback", "release-update", "release-rollback", "done"}
                or row[2] != (run["phase"] == "done")
                or not isinstance(run["started"], dict)
                or list(run["started"]) != expected[:len(run["started"])]
                or not isinstance(run["completed"], list)
                or run["completed"] != expected[:len(run["completed"])]
                or len(run["completed"]) > len(run["started"])
                or run["phase"] in ("rollback", "release-rollback") and not run["failure"]
                or run["phase"] in ("release-update", "done") and not run["failure"]
                and run["completed"] != expected):
            raise PlanError("The journal cannot confirm the recorded plan state.")
        return run

    def _lock(self):
        path = self.directory / "update-plans.lock"
        if path.resolve() != path:
            raise PlanError("The maintenance lock must be local and without links.")
        return _lock(path)

    def _rules(self, db, instance):
        rules = self.backend.version_rules(instance)
        skips = db.execute("SELECT version FROM skips WHERE instance = ?", (instance,))
        return VersionRules(rules.skipped | frozenset(row[0] for row in skips),
                            rules.paused, rules.pinned)

    def rules(self, instance: str) -> VersionRules:
        with self._lock():
            db = self._open()
            try:
                return self._rules(db, instance)
            finally:
                db.close()

    def set_skipped(self, instance: str, version: str, skip: bool, approval: str):
        """Apply an explicit choice. Displaying a proposal has no side effect."""
        with self._lock():
            db = self._open()
            try:
                self.backend.authorize_version_rules(instance, approval)
                with db:
                    if skip:
                        db.execute("INSERT OR IGNORE INTO skips VALUES (?, ?)", (instance, version))
                    else:
                        db.execute("DELETE FROM skips WHERE instance = ? AND version = ?",
                                   (instance, version))
            finally:
                db.close()

    def prune_packages(self, cache, approval, *, now):
        """Protect active plans while an authorized cache applies retention."""
        from .update_plan_cache import FilePackageCache
        from .update_plan_packages import prune

        with self._lock():
            db = self._open()
            try:
                active = db.execute("SELECT state FROM runs WHERE finished = 0")
                protected = {artifact for (state,) in active for artifact in json.loads(state)["artifacts"]}
                if isinstance(cache, FilePackageCache):
                    return cache._prune(approval, protected=protected, now=now)
                return prune(cache, approval, protected=protected, now=now)
            finally:
                db.close()

    def execute(self, plan: Plan, approval: str | None = None) -> Result:
        with self._lock(), closing(self._open()) as db:
            return self._execute(db, plan, approval)

    def resume(self) -> Result | None:
        """Recover the one unfinished plan using its recorded specification."""
        with self._lock(), closing(self._open()) as db:
            row = db.execute("SELECT id, state FROM runs WHERE finished = 0").fetchone()
            if row is None:
                return None
            try:
                plan = Plan.from_record(json.loads(row[1])["plan"])
            except (KeyError, TypeError, ValueError):
                raise PlanError("The unfinished plan could not be read from its journal.") from None
            if plan.key != row[0]:
                raise PlanError("The unfinished plan's identity could not be confirmed.")
            return self._execute(db, plan, None)

    def _execute(self, db, plan, approval):
        run = self._run(db, plan)
        if run is None:
            if db.execute("SELECT 1 FROM runs WHERE finished = 0").fetchone():
                raise PlanError("Reconcile the unfinished plan before starting another one.")
            if approval is None:
                raise PlanError("The exact plan requires approval.")
            try:
                self._prepare(db, plan, approval)
            except Exception as exc:
                raise PlanError(self._message(exc)) from None
            run = {"plan": asdict(plan), "phase": "forward", "started": {}, "completed": [],
                   "restored": [], "failure": None, "artifacts": sorted({
                       release.artifact for step in plan.steps for release in (step.before, step.after)
                   })}
            self._save(db, plan, run)
            self._forward(db, plan, run, approval)
        elif run["phase"] == "forward":
            run["failure"] = "The update was interrupted."
            run["phase"] = "rollback"
            self._save(db, plan, run)
        if run["phase"] == "rollback":
            try:
                self._rollback(db, plan, run)
            except Exception as exc:
                return Result("failed", "blocked", run["failure"],
                              rollback_error=self._message(exc))
        if run["phase"] in ("release-update", "release-rollback"):
            return self._release(db, plan, run)
        return self._result(plan, run)

    def _operation(self, plan, step):
        return f"{plan.key}:{step.instance}"

    def _message(self, error):
        if isinstance(error, PlanError):
            return str(error)
        return "Maintenance evidence is unavailable. Reconcile the recorded plan."

    def _inspect(self, instance):
        current = self.backend.observe(instance)
        if not isinstance(current, Observation) or not all(
            isinstance(value, str) and value for value in asdict(current).values()
        ):
            raise PlanError(f"Incomplete live evidence for {instance}.")
        return current

    def _check_rules(self, db, plan, approval):
        self.backend.authorize(plan, approval)
        for step in plan.steps:
            if not self._rules(db, step.instance).allows(step.before, step.after):
                raise PlanError(f"A current version restriction blocks {step.instance}.")

    def _prepare(self, db, plan, approval):
        baseline = dict(plan.baseline)
        if (not plan.steps or len({step.instance for step in plan.steps}) != len(plan.steps)
                or len(baseline) != len(plan.baseline) or _conflict(baseline)
                or any(baseline.get(step.instance) != step.before or step.before == step.after
                       for step in plan.steps)
                or _conflict(plan.targets)):
            raise PlanError("The approved plan has an invalid dependency set.")
        changed = {step.instance for step in plan.steps}
        for step in plan.steps:
            if any(req.instance in changed for req in step.after.requirements):
                raise PlanError("The approved steps are out of dependency order.")
            changed.remove(step.instance)
        if plan.manual_return is not None and not any(
            step.instance == plan.manual_return and step.requested and _earlier(step.before, step.after)
            for step in plan.steps
        ):
            raise PlanError("The selected package is not a verified earlier version.")
        if plan.manual_return is None and any(_earlier(step.before, step.after) for step in plan.steps):
            raise PlanError("An earlier version requires a manual return plan.")
        self._check_rules(db, plan, approval)
        states = {name: self._inspect(name) for name in baseline}
        for name, release in plan.baseline:
            if states[name].release != release.artifact:
                raise PlanError(f"The installed package changed for {name}.")
        for step in plan.steps:
            current = states[step.instance]
            operation = self._operation(plan, step)
            self.backend.check(step, current, step.after, mode="forward",
                               operation=operation, origin=current)
            self.backend.check(step, current, step.before, mode="prepare-rollback",
                               operation=operation, origin=current)

    def _switch(self, plan, step, current, target, mode, origin):
        operation = self._operation(plan, step)
        self.backend.check(step, current, target, mode=mode, operation=operation, origin=origin)
        self.backend.switch(step, current, target, mode=mode, operation=operation, origin=origin)
        observed = self._inspect(step.instance)
        if (observed.release != target.artifact
                or observed.confirmed_state != current.confirmed_state
                or (mode == "rollback" and observed.schema != origin.schema)):
            raise PlanError(f"The confirmed state could not be verified for {step.instance}.")

    def _forward(self, db, plan, run, approval):
        try:
            self.backend.quiesce(plan)
            self._prepare(db, plan, approval)
            for step in plan.steps:
                self._check_rules(db, plan, approval)
                current = self._inspect(step.instance)
                if current.release != step.before.artifact:
                    raise PlanError(f"The installed package changed for {step.instance}.")
                run["started"][step.instance] = asdict(current)
                self._save(db, plan, run)
                self._switch(plan, step, current, step.after, "forward", current)
                run["completed"].append(step.instance)
                self._save(db, plan, run)
            self._verify(plan, plan.targets)
        except Exception as exc:
            run["failure"] = self._message(exc)
            run["phase"] = "rollback"
        else:
            run["phase"] = "release-update"
        self._save(db, plan, run)

    def _rollback(self, db, plan, run):
        self.backend.quiesce(plan)
        for name, release in plan.baseline:
            if name not in run["started"] and self._inspect(name).release != release.artifact:
                raise PlanError(f"The installation changed independently for {name}.")
        outstanding = []
        # Reassess every started step, including an inverse transition that
        # may already have completed before its journal marker was written.
        for step in reversed(plan.steps):
            name = step.instance
            if name not in run["started"]:
                continue
            origin = Observation(**run["started"][name])
            current = self._inspect(name)
            operation = self._operation(plan, step)
            effect = self.backend.effect(step, current, origin, operation)
            if effect not in ("untouched", "restored", "requires-rollback"):
                raise PlanError(f"The effects on {name} could not be determined.")
            if effect == "requires-rollback":
                self.backend.check(step, current, step.before, mode="rollback",
                                   operation=operation, origin=origin)
                outstanding.append((step, current, origin))
            elif current.release != step.before.artifact or current.schema != origin.schema:
                raise PlanError(f"The previous state could not be verified for {name}.")
        # No inverse switch starts until the entire return path is proven.
        for step, current, origin in outstanding:
            if self._inspect(step.instance) != current:
                raise PlanError(f"The live state changed before returning {step.instance}.")
            self._switch(plan, step, current, step.before, "rollback", origin)
            run["restored"].append(step.instance)
            self._save(db, plan, run)
        self._verify(plan, dict(plan.baseline))
        run["phase"] = "release-rollback"
        self._save(db, plan, run)

    def _verify(self, plan, versions):
        for name, release in versions.items():
            if self._inspect(name).release != release.artifact:
                raise PlanError(f"The expected package is absent for {name}.")
        self.backend.verify(plan, versions)

    def _release(self, db, plan, run):
        forward = run["phase"] == "release-update"
        versions = plan.targets if forward else dict(plan.baseline)
        try:
            # The backend atomically rechecks live evidence at reopening and
            # recognizes an earlier completed release for this operation key.
            self.backend.release(plan, versions)
        except Exception as exc:
            if forward:
                return Result("blocked", "not-started", self._message(exc))
            return Result("failed", "blocked", run["failure"], rollback_error=self._message(exc))
        run["phase"] = "done"
        self._save(db, plan, run)
        return self._result(plan, run)

    def _result(self, plan, run):
        if run["failure"]:
            return Result("failed", "restored", run["failure"])
        proposal = next(((step.instance, step.before.version) for step in plan.steps
                         if step.instance == plan.manual_return), None)
        return Result("succeeded", "not-needed", skip_proposal=proposal)
