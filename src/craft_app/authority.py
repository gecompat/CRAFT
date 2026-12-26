"""Resolve the current pilot permissions at one trusted request boundary."""

from hashlib import sha256
from math import isfinite


SESSION_IDLE_SECONDS = 900
SESSION_MAX_SECONDS = 28800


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


def resolve_session(state, token, now):
    """Read one consistent state. Login identifies the reader, never their documents."""
    try:
        ticket = state["sessions"][sha256(token.encode()).hexdigest()]
        actor = identifier(ticket["actor"])
        require_active_actor(state, actor)
        _, end = window(None, ticket.get("expires"))
        if not (0 <= now - ticket["last"] < SESSION_IDLE_SECONDS
                and 0 <= now - ticket["start"] < SESSION_MAX_SECONDS
                and (end is None or now < end)):
            raise PermissionError()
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
