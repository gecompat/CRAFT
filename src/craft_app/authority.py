"""Resolve the current pilot permissions at one trusted request boundary."""

from dataclasses import dataclass
from hashlib import sha256
import json
from math import isfinite


SESSION_IDLE_SECONDS = 900
SESSION_MAX_SECONDS = 28800
_SESSION_POLICY_FIELD = "session_policy"
NORMAL_SESSION_SETTINGS = "normal_session_settings"
PORTAL_FULL_MFA = "portal_full_mfa"
_PORTAL_MFA_EVENTS = "portal_mfa_events"


@dataclass(frozen=True)
class SessionPolicy:
    """Time limits in whole seconds for a newly issued normal session."""

    idle_seconds: int = SESSION_IDLE_SECONDS
    max_seconds: int = SESSION_MAX_SECONDS

    def __post_init__(self):
        if (type(self.idle_seconds) is not int or type(self.max_seconds) is not int
                or not 1 <= self.idle_seconds <= self.max_seconds <= 2**31 - 1):
            raise ValueError("Invalid session policy")

    def _write(self, record):
        if self == _DEFAULT_SESSION_POLICY:
            record.pop(_SESSION_POLICY_FIELD, None)
        else:
            record[_SESSION_POLICY_FIELD] = [self.idle_seconds, self.max_seconds]


_DEFAULT_SESSION_POLICY = SessionPolicy()


def configured_session_policy(state, default):
    """Select the confirmed settings within a trusted issuer's state snapshot."""
    if type(default) is not SessionPolicy:
        raise ValueError("An explicit session policy default is required")
    if NORMAL_SESSION_SETTINGS not in state:
        return default
    settings = state[NORMAL_SESSION_SETTINGS]
    return SessionPolicy(settings["idle"], settings["maximum"])


def session_policy(ticket):
    """Read the policy selected by the trusted issuer of a stored ticket."""
    if _SESSION_POLICY_FIELD not in ticket:
        return _DEFAULT_SESSION_POLICY
    pair = ticket[_SESSION_POLICY_FIELD]
    if type(pair) is not list or len(pair) != 2:
        raise ValueError("Invalid stored session policy")
    return SessionPolicy(*pair)


def identifier(value):
    if not isinstance(value, str) or not value or value != value.strip() or "\0" in value:
        raise ValueError("Invalid identifier")
    return value


def identifiers(values):
    if not isinstance(values, (list, tuple, set, frozenset)):
        raise ValueError("Expected identifiers")
    return {identifier(value) for value in values}


def window(start, end):
    for bound in (start, end):
        if bound is not None and (type(bound) not in (int, float) or not isfinite(bound)):
            raise ValueError("Invalid time boundary")
    if start is not None and end is not None and start >= end:
        raise ValueError("Invalid time interval")
    return [start, end]


def require_active_actor(state, actor):
    if actor in identifiers(state.get("blocked_actors", [])):
        raise PermissionError("Account is blocked")


def session_window(ticket):
    """Return the exclusive idle and absolute deadlines of a stored ticket."""
    policy = session_policy(ticket)
    last, start = ticket["last"], ticket["start"]
    if last is None or start is None:
        raise ValueError("Invalid session timestamps")
    window(last, None)
    window(start, None)
    _, hard_end = window(None, ticket.get("expires"))
    idle_end, absolute_end = last + policy.idle_seconds, start + policy.max_seconds
    window(None, idle_end)
    window(None, absolute_end)
    return idle_end, absolute_end if hard_end is None else min(absolute_end, hard_end)


def require_session_window(ticket, now):
    """Require a live ticket at the given cutoff and return its deadlines."""
    idle_end, absolute_end = session_window(ticket)
    if not max(ticket["last"], ticket["start"]) <= now < min(idle_end, absolute_end):
        raise PermissionError()
    return idle_end, absolute_end


def resolve_session(state, token, now):
    """Read one consistent state. Login identifies the reader, never their documents."""
    try:
        ticket = state["sessions"][sha256(token.encode()).hexdigest()]
        actor = identifier(ticket["actor"])
        require_active_actor(state, actor)
        require_session_window(ticket, now)
        allowed = identifiers(state["grants"][actor])
        for group in identifiers(state.get("memberships", {}).get(actor, [])):
            allowed.update(identifiers(state["groups"][group]))
        allowed.difference_update(identifiers(state.get("denied", {}).get(actor, [])))
        allowed.difference_update(identifiers(state["retired"]))
        start, end = window(*state.get("validity", {}).get(actor, [None, None]))
        if (start is not None and now < start) or (end is not None and now >= end):
            allowed.clear()
        return actor, allowed, identifier(state["issuer"]), state["revision"]
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
        raise PermissionError() from None


def _credential_pin(account):
    return sha256(json.dumps([account["login"], account["password"]], sort_keys=True).encode("ascii")).hexdigest()


def bind_portal_mfa(state, ticket, verified, *, activation_factor):
    """Bind the trusted sign-in adapter's already consumed event to a new ticket."""
    try:
        if type(verified) is not tuple or len(verified) != 4:
            raise PermissionError()
        issuer, actor, factor, sequence = verified
        account = state["local_accounts"][ticket["actor"]]
        if (issuer != state["issuer"] or actor != ticket["actor"] or account.get("admin_only")
                or not 1 <= len(identifier(factor)) <= 128 or not factor.isprintable()
                or type(sequence) is not int or not 0 <= sequence < 2**63
                or activation_factor is not None and activation_factor != (factor, sequence)):
            raise PermissionError()
        events = state.get(_PORTAL_MFA_EVENTS, {}).get(actor, {})
        if sequence <= events.get(factor, -1):
            raise PermissionError()
        proof = {
            "issuer": issuer, "actor": actor, "factor": factor, "credential": _credential_pin(account),
            "activation": activation_factor is not None,
        }
        state.setdefault(_PORTAL_MFA_EVENTS, {}).setdefault(actor, {})[factor] = sequence
        ticket[PORTAL_FULL_MFA] = proof
    except (AttributeError, KeyError, TypeError, ValueError):
        raise PermissionError("Full portal sign-in denied") from None


def portal_mfa_access(state, token, factor, now):
    """Check the exact live ticket and current credential under the caller's authority."""
    try:
        actor, _, issuer, _ = resolve_session(state, token, now)
        ticket = state["sessions"][sha256(token.encode()).hexdigest()]
        proof = ticket[PORTAL_FULL_MFA]
        account = state["local_accounts"][actor]
        if (account.get("admin_only") or "remembered_browser" in ticket or type(factor) is not str
                or (proof["issuer"], proof["actor"], proof["factor"]) != (issuer, actor, factor)
                or proof["credential"] != _credential_pin(account)
                or proof["activation"] and account.get("activation_factor", {}).get("id") != factor):
            raise PermissionError()
    except (AttributeError, KeyError, TypeError, ValueError):
        raise PermissionError() from None
