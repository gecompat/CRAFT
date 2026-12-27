"""Read-only departure reports from trusted, registered product modules."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from .authority import identifier, identifiers


@dataclass(frozen=True)
class DepartureScope:
    actor: str
    mode: str
    membership: str | None
    revision: int
    blocked_in_base: bool


@dataclass(frozen=True)
class ModuleImpact:
    """Opaque references only. Adapters must exclude personal data and contents."""

    ending_rights: tuple[str, ...] = ()
    retained_rights: tuple[str, ...] = ()
    responsibilities: tuple[str, ...] = ()
    transferable_business_objects: tuple[str, ...] = ()
    block_confirmed: bool = False


DepartureAdapter = Callable[[DepartureScope], ModuleImpact | None]


@dataclass(frozen=True)
class ModuleReport:
    module: str
    impact: ModuleImpact | None
    block_status: str


@dataclass(frozen=True)
class DepartureAnalysis:
    scope: DepartureScope
    modules: tuple[ModuleReport, ...]

    @property
    def complete(self):
        """All modules included in this preview returned an analysis."""
        return all(report.impact is not None for report in self.modules)


def validate_request(mode, membership):
    if mode == "partial":
        return identifier(membership)
    if mode not in ("regular", "immediate") or membership is not None:
        raise ValueError("Invalid departure scope")
    return None


def _base_impact(state, scope):
    actor = scope.actor
    memberships = identifiers(state.get("memberships", {}).get(actor, []))
    if scope.membership is not None and scope.membership not in memberships:
        raise ValueError("Unknown group membership")
    excluded = (identifiers(state.get("denied", {}).get(actor, []))
                | identifiers(state["retired"]))
    groups = state.get("groups", {})
    active = identifiers(state["grants"][actor]) - excluded
    retained = set(active)
    for membership in memberships:
        granted = identifiers(groups[membership]) - excluded
        active.update(granted)
        if membership != scope.membership:
            retained.update(granted)
    if scope.membership is None:
        retained.clear()
    return ModuleImpact(ending_rights=tuple(sorted(active - retained)),
                        retained_rights=tuple(sorted(retained)),
                        block_confirmed=scope.blocked_in_base)


def _report(name, scope, impact):
    if not scope.blocked_in_base:
        status = "not_applicable"
    elif impact is not None and impact.block_confirmed:
        status = "confirmed"
    else:
        status = "unconfirmed"
    return ModuleReport(name, impact, status)


def _read_adapter(adapter, scope):
    if adapter is None:
        return None
    try:
        impact = adapter(scope)
        if type(impact) is not ModuleImpact or type(impact.block_confirmed) is not bool:
            return None
        values = (impact.ending_rights, impact.retained_rights, impact.responsibilities,
                  impact.transferable_business_objects)
        if any(type(items) is not tuple for items in values):
            return None
        references = tuple(tuple(sorted(identifiers(items))) for items in values)
        if set(references[0]).intersection(references[1]):
            return None
        if any(not value.isprintable() for items in references for value in items):
            return None
        return ModuleImpact(*references, block_confirmed=impact.block_confirmed)
    except Exception:
        # A failed module is pending; its exception can contain private details.
        return None


def _module_names(names):
    names = identifiers(names)
    if "base" in names or any(not name.isprintable() for name in names):
        raise ValueError("Invalid departure module name")
    return names


def analyze(state, scope, adapters: Mapping[str, DepartureAdapter | None], *, expected_modules=None):
    """Keep missing expected modules visible, independent of adapter availability."""
    registrations = dict(adapters.items())
    names = _module_names(tuple(registrations))
    if expected_modules is not None:
        expected = _module_names(expected_modules)
        if names - expected:
            raise ValueError("Unexpected departure module registration")
        names = expected
    if any(adapter is not None and not callable(adapter) for adapter in registrations.values()):
        raise ValueError("Invalid departure module adapter")
    reports = [_report("base", scope, _base_impact(state, scope))]
    reports.extend(_report(name, scope, _read_adapter(registrations.get(name), scope))
                   for name in sorted(names))
    return DepartureAnalysis(scope, tuple(reports))
