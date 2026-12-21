"""Package selection and retention for coordinated maintenance."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Mapping, Protocol

from . import installer
from .update_plan import PlanError


@dataclass(frozen=True)
class RetentionPolicy:
    predecessors: int = 2
    days: int | None = None
    automatic: bool = True

    def __post_init__(self):
        if (type(self.predecessors) is not int or self.predecessors < 0
                or self.days is not None and (type(self.days) is not int or self.days < 0)
                or type(self.automatic) is not bool):
            raise PlanError("Invalid package retention settings.")


@dataclass(frozen=True)
class EffectiveRetention:
    policy: RetentionPolicy
    sources: Mapping[str, str]


def resolve_retention(default: RetentionPolicy, overrides: Mapping) -> EffectiveRetention:
    fields = ("predecessors", "days", "automatic")
    if set(overrides) - set(fields):
        raise PlanError("Unknown package retention setting.")
    policy = RetentionPolicy(**{name: overrides.get(name, getattr(default, name)) for name in fields})
    sources = {name: "instance" if name in overrides else "installation" for name in fields}
    return EffectiveRetention(policy, sources)


@dataclass(frozen=True)
class Package:
    instance: str
    artifact: str
    last_active: datetime | None
    installed: bool = False
    marked: bool = False
    required_by: frozenset[str] = frozenset()
    usage_known: bool = False


@dataclass(frozen=True)
class CacheSnapshot:
    revision: str
    entries: tuple[Package, ...]
    policies: Mapping[str, EffectiveRetention]


class Cache(Protocol):
    def authorize_cleanup(self, approval: str) -> None: ...

    def snapshot(self) -> CacheSnapshot: ...

    def remove_if_current(self, package: Package, revision: str) -> bool: ...


def removable(snapshot: CacheSnapshot, *, now: datetime, protected=frozenset()) -> tuple[Package, ...]:
    """Select uniquely identified packages with no current retention reason."""
    candidates = []
    keep = set(protected)
    for instance, effective in snapshot.policies.items():
        local = [package for package in snapshot.entries if package.instance == instance]
        policy = effective.policy
        if not policy.automatic or sum(package.installed for package in local) != 1:
            keep.update(package.artifact for package in local)
            continue
        predecessors = sorted((package for package in local
                               if package.last_active is not None and not package.installed),
                              key=lambda package: (package.last_active, package.artifact),
                              reverse=True)
        for package in predecessors[:policy.predecessors]:
            age = now - package.last_active
            if policy.days is None or age <= timedelta(days=policy.days):
                keep.add(package.artifact)
    for package in snapshot.entries:
        if (package.installed or package.marked or package.required_by or not package.usage_known
                or package.instance not in snapshot.policies):
            keep.add(package.artifact)
        else:
            candidates.append(package)
    by_artifact = {package.artifact: package for package in candidates if package.artifact not in keep}
    return tuple(by_artifact.values())


def prune(cache: Cache, approval: str, *, now: datetime, protected=frozenset()) -> tuple[str, ...]:
    cache.authorize_cleanup(approval)
    removed = []
    for package in removable(cache.snapshot(), now=now, protected=protected):
        cache.authorize_cleanup(approval)
        fresh = cache.snapshot()
        current = next((item for item in removable(fresh, now=now, protected=protected)
                        if item == package), None)
        if current is not None and cache.remove_if_current(current, fresh.revision):
            removed.append(current.artifact)
    return tuple(removed)


@dataclass(frozen=True)
class WheelBundle:
    wheelhouse: Path
    manifest: Path
    artifact: str

    def check(self) -> dict:
        """Run installer preflight against an independently approved manifest identity."""
        if installer._digest(installer.read(self.manifest)) != self.artifact:
            raise PlanError("The package manifest differs from the approved release.")
        result = installer.execute(SimpleNamespace(action="preflight",
                                                   wheelhouse=self.wheelhouse,
                                                   manifest=self.manifest))
        if installer._digest(installer.read(self.manifest)) != self.artifact:
            raise PlanError("The package manifest changed during verification.")
        return result


class BundleSource(Protocol):
    def allows_artifact(self, artifact: str) -> bool: ...

    def local(self, artifact: str) -> WheelBundle | None: ...

    def permits(self, artifact: str, source: str) -> bool: ...

    def fetch(self, artifact: str, source: str) -> WheelBundle: ...


def select_bundle(repository: BundleSource, artifact: str, *, download_from: str | None = None):
    """Check a local bundle or obtain it from one explicitly selected source."""
    if not repository.allows_artifact(artifact):
        raise PlanError("The selected package is restricted.")
    bundle = repository.local(artifact)
    if bundle is None:
        if download_from is None:
            raise PlanError("The required package is unavailable offline.")
        if not repository.permits(artifact, download_from):
            raise PlanError("The selected package source is restricted.")
        bundle = repository.fetch(artifact, download_from)
    if bundle.artifact != artifact:
        raise PlanError("The supplied package does not match the selected release.")
    bundle.check()
    if not repository.allows_artifact(artifact):
        raise PlanError("The selected package is restricted.")
    return bundle
