"""Activate or withdraw one already prepared Archive assignment through the live authority."""

from dataclasses import dataclass
import json
import re
from typing import Callable

from .authority import require_active_actor, window
from .service import Rights, digest
from .store import CommitNotApplied, CommitOutcomeUnknown, CommitWindowClosed, StaleGeneration
from .system_administration import SystemAdministration, _factor, _receipt


ASSIGN_SCOPE = "archive-assignment:assign"
REVOKE_SCOPE = "archive-assignment:revoke"
_ASSIGNMENTS = "archive_assignment_bindings"
_OPERATIONS = "archive_assignment_operations"
_SCOPES = {"assign": ASSIGN_SCOPE, "revoke": REVOKE_SCOPE}
_ID = re.compile(r"[a-f0-9]{32}")
_SHA = re.compile(r"[a-f0-9]{64}")
_DENIED = "Archive assignment is unavailable. Check the prepared assignment and confirm again."
_UNCONFIRMED = "The archive assignment was not confirmed. Check this operation before submitting a new one."


def _require(condition):
    if not condition:
        raise PermissionError(_DENIED)


def _identifier(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None and value != "0" * len(value)


def _fingerprint(value):
    return digest(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii"))


@dataclass(frozen=True)
class PreparedArchiveAssignment:
    """An independently approved owner and profile, supplied by a trusted adapter."""

    owner: tuple[str, str]
    reference: str
    profile_sha256: str
    valid_from: float
    valid_until: float

    def __post_init__(self):
        if (type(self.owner) is not tuple or len(self.owner) != 2 or not all(_identifier(v, _ID) for v in self.owner)
                or not _identifier(self.reference, _ID) or not _identifier(self.profile_sha256, _SHA)
                or self.valid_from is None or self.valid_until is None):
            raise ValueError("An exact prepared archive assignment is required")
        window(self.valid_from, self.valid_until)


@dataclass(frozen=True)
class ArchiveAssignmentHold:
    """Keep the original profile and current admin factor stable until the operation returns."""

    assignment: PreparedArchiveAssignment
    factor: str
    check: Callable[[], bool]


class ArchiveAssignmentAdministration:
    """An explicit opt-in contract for one prepared, non-administrative account."""

    def __init__(self, rights):
        self._store = rights.store

    def change(self, token, mode, action, operation, revision, *, hold, confirm_only=False):
        """Apply one direct grant and receipt, or read the same operation without writing.

        The trusted hold supplies only an independently authorized binding. Its check
        verifies the held profile and factor without reopening this authority. Callers
        must keep both stable through the timed compare-and-set. A renewed admin mode
        for the same actor and purpose can read the original result. No paths, provider
        changes or new accounts are accepted.
        """
        return self._change(token, mode, action, operation, revision, hold, confirm_only, portal_session=False)

    def change_from_session(self, token, action, operation, revision, *, hold, confirm_only=False):
        """Use the same Archive scope and CAS from a fully authenticated portal session."""
        return self._change(token, None, action, operation, revision, hold, confirm_only, portal_session=True)

    def _change(self, token, mode, action, operation, revision, hold, confirm_only, *, portal_session):
        _require(type(action) is str and action in _SCOPES and _identifier(operation, _ID)
                 and type(revision) is int and 0 <= revision < 2**63 - 1
                 and type(confirm_only) is bool and callable(hold))
        scope = _SCOPES[action]
        mode_digest = None if portal_session else _receipt(mode)
        enable = action == "assign"

        with hold() as held:
            _require(type(held) is ArchiveAssignmentHold and type(held.assignment) is PreparedArchiveAssignment
                     and callable(held.check) and held.check() is True)
            assignment, factor = held.assignment, _factor(held.factor)
            assignment_key = _fingerprint(assignment.reference)
            binding = _fingerprint((assignment.owner, assignment.reference, assignment.profile_sha256))
            label = "archive-draft-" + assignment.reference

            with self._store.pinned_with_clock() as (generation, state, clock):
                now = clock()
                if portal_session:
                    administrator, access_end = SystemAdministration._session_access(state, token, scope, factor, now)
                else:
                    administrator, access_end = SystemAdministration._mode_access(state, token, scope, mode_digest,
                                                                                  factor, now)
                grant_end = self._owner_end(state, assignment, label, now, enable)
                end = min(bound for bound in (access_end, assignment.valid_until, grant_end) if bound is not None)
                _require(assignment.valid_from <= now < end)
                operator = administrator if portal_session else administrator[:2]
                request = _fingerprint((operator, action, binding, revision, operation))
                operations = state.setdefault(_OPERATIONS, {})
                existing = operations.get(operation)
                if existing is not None:
                    _require(existing["request"] == request and held.check() is True and clock() < end)
                    return existing["receipt"].copy()
                _require(not confirm_only)
                self._apply(state, generation, assignment.owner[1], assignment_key, binding, label, revision, enable)
                receipt = {"operation": operation, "revision": revision + 1,
                           "status": "assigned" if enable else "revoked", "receipt": request}
                operations[operation] = {"request": request, "receipt": receipt}

            _require(held.check() is True)
            try:
                self._store.commit(generation, state, valid_during=(now, end))
            except (CommitWindowClosed, StaleGeneration):
                raise PermissionError(_DENIED) from None
            except (CommitNotApplied, CommitOutcomeUnknown):
                raise RuntimeError(_UNCONFIRMED) from None
            return receipt.copy()

    @staticmethod
    def _owner_end(state, assignment, label, now, enable):
        issuer, actor = assignment.owner
        try:
            account = state["local_accounts"][actor]
            _require(state["issuer"] == issuer and actor in state["grants"] and
                     not account.get("administrator") and not account.get("admin_only"))
            if not enable:
                return None
            require_active_actor(state, actor)
            start, end = window(*state.get("validity", {}).get(actor, (None, None)))
            _require((start is None or start <= now) and (end is None or now < end)
                     and label not in state["retired"] and label not in state.get("denied", {}).get(actor, ()))
        except (PermissionError, KeyError, TypeError, ValueError):
            raise PermissionError(_DENIED) from None
        return end

    @staticmethod
    def _apply(state, generation, actor, key, binding, label, revision, enable):
        direct = set(state["grants"][actor])
        assigned = label in direct
        bindings = state.setdefault(_ASSIGNMENTS, {})
        previous = bindings.get(key, {"binding": binding, "revision": 0, "assigned": False})
        _require(previous == {"binding": binding, "revision": revision, "assigned": assigned} and assigned != enable)
        if enable:
            _require(not any(label in labels for other, labels in state["grants"].items() if other != actor))
        labels = direct | {label} if enable else direct - {label}
        Rights._set_grants(generation, state, actor, labels)
        bindings[key] = {"binding": binding, "revision": revision + 1, "assigned": enable}
