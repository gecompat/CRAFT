"""Persist a narrowly scoped browser sign-in grant in the live CRAFT authority.

Only a trusted portal adapter may call this interface. The adapter verifies
fresh password/MFA and explicit opt-in on enrollment. On resumption it consumes
a fresh, short-lived possession challenge bound to the reference, public key,
scope and sequence. It holds its current access policy, external factor and
device registration stable through the authority write. None of those inputs
may be copied unchecked from a client request.
"""

import json
from math import isfinite
import re
import secrets

from .authority import (SessionPolicy, configured_session_policy, require_active_actor, resolve_session,
                        session_policy, session_window, window)
from .service import digest
from .store import StaleGeneration


_ENROLLMENT_SECONDS = 120
_PROOF_SECONDS = 120
_GRANTS = "remembered_browsers"
_REFERENCE = "remembered_browser"
_FRESH_SESSION = "remembered_fresh_session"
_DENIED = "Browser sign-in unavailable. Sign in with your password and second factor."
_REMEMBER_POLICY = SessionPolicy()


def _hex_id(value, size):
    if type(value) is not str or len(value) != size or not re.fullmatch(r"[0-9a-f]+", value):
        raise PermissionError(_DENIED)
    return value


def _time(value):
    if type(value) not in (int, float) or not isfinite(value):
        raise PermissionError(_DENIED)
    return value


def _grants(state):
    records = state.get(_GRANTS, {})
    if type(records) is not dict:
        raise PermissionError(_DENIED)
    return records


def _drop_sessions(state, reference):
    sessions = state.get("sessions", {})
    for ticket, session in list(sessions.items()):
        if session.get(_REFERENCE) == reference:
            del sessions[ticket]


def _revoke(state, records, reference):
    del records[reference]
    if not records:
        del state[_GRANTS]
    _drop_sessions(state, reference)


def invalidate_remembered_browsers(state, actor, *, keep_token=None):
    """Revoke the actor's grants in an authority write.

    When ending all other sessions, the trusted adapter may pass the current
    session only after authenticating it against this same state.
    """
    keep = None
    if keep_token is not None:
        session = state.get("sessions", {}).get(digest(keep_token.encode()))
        if not session or session["actor"] != actor:
            raise PermissionError(_DENIED)
        keep = session.get(_REFERENCE)
    records = _grants(state)
    for reference, record in list(records.items()):
        if record["actor"] == actor and reference != keep:
            _revoke(state, records, reference)


def _account(state, actor):
    """Only a regular local account with the established external portal factor."""
    account = state.get("local_accounts", {}).get(actor)
    if (not account or actor not in state.get("grants", {}) or account.get("administrator")
            or account.get("admin_only") or "activation_factor" in account):
        raise PermissionError(_DENIED)
    require_active_actor(state, actor)
    credential = account.get("password")
    login = account.get("login")
    if type(credential) is not dict or credential.get("scheme") != "scrypt-1" or type(login) is not str:
        raise PermissionError(_DENIED)
    return digest(json.dumps([login, credential], sort_keys=True).encode("ascii"))


def _browser_policy(record):
    try:
        policy = session_policy(record)
        return SessionPolicy(min(policy.idle_seconds, _REMEMBER_POLICY.idle_seconds),
                             min(policy.max_seconds, _REMEMBER_POLICY.max_seconds))
    except ValueError:
        raise PermissionError(_DENIED) from None


def _browser_deadline(record):
    last, expires = _time(record["last"]), _time(record["expires"])
    return min(expires, last + _browser_policy(record).idle_seconds)


def _valid_until(state, actor, record, now):
    start, end = window(*state.get("validity", {}).get(actor, [None, None]))
    expires, last = _time(record["expires"]), _time(record["last"])
    limit = expires if end is None else min(expires, end)
    if not last <= now < limit or (start is not None and now < start):
        raise PermissionError(_DENIED)
    return limit


def _active_until(state, actor, record, now):
    limit = min(_valid_until(state, actor, record, now), _browser_deadline(record))
    if now >= limit:
        raise PermissionError(_DENIED)
    return limit


class RememberedBrowsers:
    """Enroll, resume and revoke grants for a trusted fixed-profile adapter."""

    def __init__(self, rights):
        self._rights = rights
        self._store = rights.store

    def _change(self, operation):
        for _ in range(5):
            generation, state = self._store.load()
            now = self._store.now()
            try:
                result, end = operation(state, now)
                if result is False:
                    return False
                bounds = None if end is None else (now, end)
                self._store.commit(generation, state, valid_during=bounds)
            except StaleGeneration:
                continue
            except PermissionError:
                raise PermissionError(_DENIED) from None
            return result
        raise PermissionError(_DENIED)

    @staticmethod
    def _session(state, token, now):
        actor, _, issuer, _ = resolve_session(state, token, now)
        ticket = digest(token.encode())
        return issuer, actor, ticket, state["sessions"][ticket]

    @classmethod
    def _linked(cls, state, token, reference, scope, now):
        issuer, actor, _, session = cls._session(state, token, now)
        record = _grants(state).get(reference)
        if (session.get(_REFERENCE) != reference or not record or record["scope"] != scope
                or (record["issuer"], record["actor"]) != (issuer, actor)
                or record["account"] != _account(state, actor)):
            raise PermissionError(_DENIED)
        return session, record, _valid_until(state, actor, record, now)

    @staticmethod
    def _registration(state, reference, scope, key_fingerprint, now):
        record = _grants(state).get(reference)
        if (not record or record["scope"] != scope or record["key"] != key_fingerprint
                or record["issuer"] != state.get("issuer")
                or record["account"] != _account(state, record["actor"])):
            raise PermissionError(_DENIED)
        return record, _active_until(state, record["actor"], record, now)

    def enroll(self, token, *, reference, scope, factor, key_fingerprint, expires_at, verified_until):
        """Create a fresh grant from a just-authenticated session and confirmed browser."""
        _hex_id(reference, 32)
        _hex_id(scope, 64)
        _hex_id(factor, 64)
        _hex_id(key_fingerprint, 64)
        _time(expires_at)
        _time(verified_until)

        def enroll(state, now):
            issuer, actor, _, session = self._session(state, token, now)
            start = session["start"]
            policy = _browser_policy(session)
            idle_end, absolute_end = session_window(session)
            records = _grants(state)
            if (reference in records or _REFERENCE in session
                    or not now < verified_until <= start + _ENROLLMENT_SECONDS
                    or not now < expires_at <= min(absolute_end, start + policy.max_seconds)):
                raise PermissionError(_DENIED)
            for old_reference, old in list(records.items()):
                if (old["actor"] == actor and old["scope"] == scope
                        and now >= _browser_deadline(old)):
                    _revoke(state, records, old_reference)
            record = {
                "issuer": issuer, "actor": actor, "scope": scope, "key": key_fingerprint,
                "factor": factor, "account": _account(state, actor), "last": now,
                "expires": expires_at, "sequence": secrets.token_hex(16),
            }
            policy._write(record)
            limit = _active_until(state, actor, record, now)
            records[reference] = record
            state[_GRANTS] = records
            session.update({_REFERENCE: reference, "expires": expires_at})
            if session_policy(session) != SessionPolicy():
                session[_FRESH_SESSION] = True
            return None, min(limit, verified_until, idle_end)

        self._change(enroll)

    def sequence(self, reference, *, scope, key_fingerprint):
        """Read the current sequence to bind into a new possession challenge."""
        _hex_id(reference, 32)
        _hex_id(scope, 64)
        _hex_id(key_fingerprint, 64)
        _, state = self._store.load()
        try:
            record, _ = self._registration(state, reference, scope, key_fingerprint, self._store.now())
            return _hex_id(record["sequence"], 32)
        except PermissionError:
            raise PermissionError(_DENIED) from None

    def resume(self, reference, *, scope, key_fingerprint, sequence, verified_until, check, session_policy=None,
               use_configured_policy=False):
        """Consume the verified challenge sequence and return a fresh normal session.

        The adapter's read-only check receives the stored issuer and actor only
        after the grant is matched. It checks the current portal account/device,
        required MFA, and access policy and returns the live factor generation.
        An uncertain commit never returns a token or retries the write.
        An explicit trusted session policy starts a fresh idle window after proof.
        The original grant retains its own idle and absolute deadlines.
        """
        _hex_id(reference, 32)
        _hex_id(scope, 64)
        _hex_id(key_fingerprint, 64)
        _hex_id(sequence, 32)
        _time(verified_until)
        if type(use_configured_policy) is not bool or use_configured_policy and type(session_policy) is not SessionPolicy:
            raise ValueError("An explicit session policy default is required")

        def resume(state, now):
            record, limit = self._registration(state, reference, scope, key_fingerprint, now)
            if (record["sequence"] != sequence or not now < verified_until <= now + _PROOF_SECONDS
                    or check(record["issuer"], record["actor"]) != record["factor"]):
                raise PermissionError(_DENIED)
            actor, last, expires = record["actor"], record["last"], record["expires"]
            _drop_sessions(state, reference)
            policy = _browser_policy(record) if session_policy is None else session_policy
            if use_configured_policy:
                policy = configured_session_policy(state, policy)
            token = self._rights._issue_session(state, actor, session_policy=policy)
            session = state["sessions"][digest(token.encode())]
            session.update({_REFERENCE: reference, "expires": expires})
            if session_policy is None:
                session["last"] = last
            else:
                session[_FRESH_SESSION] = True
            record["sequence"] = secrets.token_hex(16)
            return (token, session["last"], expires), min(limit, verified_until, *session_window(session))

        return self._change(resume)

    def session_window(self, token, reference, *, scope):
        """Read the deadlines of the current bound session for the trusted adapter.

        The adapter also checks the live external factor, device and access policy.
        """
        _hex_id(reference, 32)
        _hex_id(scope, 64)
        _, state = self._store.load()
        now = self._store.now()
        try:
            session, record, limit = self._linked(state, token, reference, scope, now)
            idle_end, absolute_end = session_window(session)
            if session.get(_FRESH_SESSION) is not True:
                idle_end = min(idle_end, _browser_deadline(record))
                if now >= idle_end:
                    raise PermissionError(_DENIED)
            return now, session["last"], idle_end, min(absolute_end, limit)
        except PermissionError:
            raise PermissionError(_DENIED) from None

    def activity(self, token, reference, *, scope):
        """Advance only the inactivity deadline, after deliberate user activity."""
        _hex_id(reference, 32)
        _hex_id(scope, 64)

        def activate(state, now):
            session, record, limit = self._linked(state, token, reference, scope, now)
            end = min(limit, *session_window(session))
            grant_end = _browser_deadline(record)
            if now < grant_end:
                record["last"] = now
                end = min(end, grant_end)
            elif session.get(_FRESH_SESSION) is not True:
                raise PermissionError(_DENIED)
            session["last"] = now
            return now, end

        return self._change(activate)

    def revoke(self, token, reference, *, scope):
        """Remove a device grant and its linked sessions for the current owner."""
        _hex_id(reference, 32)
        _hex_id(scope, 64)

        def revoke(state, now):
            issuer, actor, _, _ = self._session(state, token, now)
            return self._revoke_owned(state, issuer, actor, reference, scope), None

        return self._change(revoke)

    def revoke_session(self, token, target):
        """End another own session and its grant in the same authority write."""
        confirmed = None

        def revoke(state, now):
            nonlocal confirmed
            issuer, actor, current, _ = self._session(state, token, now)
            if confirmed is None:
                other_issuer, other_actor, ticket, session = self._session(state, target, now)
                if (other_issuer, other_actor) != (issuer, actor) or ticket == current:
                    raise PermissionError(_DENIED)
                reference = session.get(_REFERENCE)
                record = _grants(state).get(reference)
                confirmed = issuer, actor, ticket, reference, record["scope"] if record else None
            owner_issuer, owner_actor, ticket, reference, scope = confirmed
            if (owner_issuer, owner_actor) != (issuer, actor):
                raise PermissionError(_DENIED)
            revoked = self._revoke_owned(state, issuer, actor, reference, scope)
            removed = state["sessions"].pop(ticket, None) is not None
            return revoked or removed, None

        return self._change(revoke)

    @staticmethod
    def _revoke_owned(state, issuer, actor, reference, scope):
        records = _grants(state)
        if reference not in records:
            return False
        record = records[reference]
        if (record["issuer"], record["actor"]) != (issuer, actor) or record["scope"] != scope:
            return False
        _revoke(state, records, reference)
        return True

    def sign_out(self, token, *, scope, reference=None):
        """End a current portal session and revoke its browser grant atomically."""
        _hex_id(scope, 64)
        if reference is not None:
            _hex_id(reference, 32)
        confirmed = None

        def end(state, now):
            nonlocal confirmed
            if confirmed is None:
                issuer, actor, ticket, session = self._session(state, token, now)
                linked = session.get(_REFERENCE)
                if linked is not None and reference not in (None, linked):
                    raise PermissionError(_DENIED)
                confirmed = issuer, actor, ticket, linked or reference
            # A competing resumption may have retired this exact session after
            # sign-out authenticated it. Keep only the confirmed revocation target.
            issuer, actor, ticket, target = confirmed
            if state.get("issuer") != issuer:
                raise PermissionError(_DENIED)
            ended = self._rights._end_session(state, ticket)
            revoked = self._revoke_owned(state, issuer, actor, target, scope)
            return ended or revoked, None

        return self._change(end)
