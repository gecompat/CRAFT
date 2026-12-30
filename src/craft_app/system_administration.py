"""Current, scoped system administration for trusted application adapters.

A local recovery administrator, an ordinary session, document grants and
delegated account creation each have their own authority. Only an explicit
system administration assignment may authorize this mode. The application
keeps its mode receipt server-side and discards it at process or session end.
"""

from contextlib import contextmanager
import json
import math
import re
import secrets

from .accounts import _authenticated, _password
from .authority import (NORMAL_SESSION_SETTINGS, SessionPolicy, configured_session_policy, identifier,
                        portal_mfa_access, require_active_actor, resolve_session, session_window, window)
from .service import _authority, digest
from .store import CommitNotApplied, CommitOutcomeUnknown, CommitWindowClosed, StaleGeneration


_GRANTS = "system_admin_grants"
_EVENTS = "system_admin_factor_events"
_MODE = "system_admin_mode"
_DENIED = "System administration is unavailable. Check your current authorization and confirm again."
_CONFIRM_SECONDS = 60
_MODE_SECONDS = 600
_RECEIPT = re.compile(r"[A-Za-z0-9_-]{43}")
_OPERATION = re.compile(r"[a-f0-9]{32}")
_MAX_REVISION = 2**53 - 1
SESSION_SETTINGS_SCOPE = "reference-lan:session-settings"


class StaleSessionSettings(ValueError):
    """The editor's expected policy revision is no longer current."""


class SessionSettingsUnconfirmed(RuntimeError):
    """Confirm the same operation before attempting another change."""


def require_session_settings_rollback(state, legacy_policy):
    """Use under the rollout's authority pin before reopening an older issuer."""
    current = configured_session_policy(state, legacy_policy)
    if legacy_policy.idle_seconds > current.idle_seconds or legacy_policy.max_seconds > current.max_seconds:
        raise PermissionError("The older issuer would extend the confirmed session settings")


def _named(value):
    value = identifier(value)
    if not value.isprintable() or len(value) > 128 or value == "*":
        raise ValueError("An exact administration binding is required")
    return value


def _receipt(mode):
    if type(mode) is not str or _RECEIPT.fullmatch(mode) is None:
        raise PermissionError(_DENIED)
    return digest(mode.encode("ascii"))


def _credential(account):
    return digest(json.dumps([account["login"], account["password"]], sort_keys=True).encode("ascii"))


def _record(event):
    if type(event) is not tuple or len(event) != 2 or type(event[1]) is not int or not 0 <= event[1] < 2**63:
        raise PermissionError(_DENIED)
    return _named(event[0]), event[1]


def _factor(value):
    try:
        return _named(value)
    except ValueError:
        raise PermissionError(_DENIED) from None


class SystemAdministration:
    """Use the same live authority as the application's ordinary sessions."""

    def __init__(self, rights):
        self._store = rights.store

    def _write(self, prepare):
        for _ in range(5):
            generation, state = self._store.load()
            result, bounds = prepare(state)
            if result is False:
                return False
            try:
                self._store.commit(generation, state, valid_during=bounds)
            except StaleGeneration:
                continue
            except CommitWindowClosed:
                raise PermissionError(_DENIED) from None
            return result
        raise RuntimeError("The administration change was not confirmed. Check the current session and try again.")

    def assign(self, actor, scope, *, enabled, valid_from=None, valid_until=None):
        """Change one explicit grant through an already authorized authority writer.

        No application session or mode receipt permits calling this method.
        Enrollment of a factor and account creation are independent operations.
        """
        actor, scope = identifier(actor), _named(scope)
        bounds = window(valid_from, valid_until)
        if type(enabled) is not bool or not enabled and bounds != [None, None]:
            raise ValueError("Use an explicit system administration grant or withdrawal")

        def update(state):
            _authority(state)
            grants = state.get(_GRANTS, {})
            scopes = grants.get(actor, {})
            existing = scopes.get(scope)
            if enabled:
                require_active_actor(state, actor)
                account = state.get("local_accounts", {}).get(actor)
                if account is None or actor not in state["grants"] or account.get("admin_only"):
                    raise PermissionError(_DENIED)
                if existing and existing["window"] == bounds:
                    return False, None
                scopes[scope] = {"id": secrets.token_hex(16), "window": bounds}
                grants[actor] = scopes
                state[_GRANTS] = grants
            elif existing is not None:
                del scopes[scope]
                if not scopes:
                    del grants[actor]
                if not grants:
                    del state[_GRANTS]
            else:
                return False, None
            state["revision"] += 1
            return True, None

        return self._write(update)

    @staticmethod
    def _access(state, token, scope, now):
        try:
            actor, _, issuer, _ = resolve_session(state, token, now)
            account = state["local_accounts"][actor]
            ticket = state["sessions"][digest(token.encode())]
            grant = state[_GRANTS][actor][scope]
            grant_start, grant_end = window(*grant["window"])
            access_start, access_end = window(*state.get("validity", {}).get(actor, [None, None]))
            last, issued = ticket["last"], ticket["start"]
            start = max(bound for bound in (last, issued, grant_start, access_start) if bound is not None)
            end = min(bound for bound in (*session_window(ticket), grant_end, access_end) if bound is not None)
            if account.get("admin_only") or not start <= now < end:
                raise PermissionError()
            return (issuer, actor, identifier(grant["id"])), account, ticket, end
        except (PermissionError, AttributeError, KeyError, TypeError, ValueError, OverflowError):
            raise PermissionError(_DENIED) from None

    def eligible(self, token, scope):
        """Return whether the current session is eligible to confirm this mode."""
        scope = _named(scope)
        _, state = self._store.load()
        try:
            self._access(state, token, scope, self._store.now())
        except PermissionError:
            return False
        return True

    def start(self, token, scope, password, *, consume_factor):
        """Confirm fresh password and MFA on the exact current session.

        The trusted adapter's callback consumes one fresh factor response and
        returns its opaque factor generation and increasing event sequence.
        Keep the external factor binding stable through this call. The callback
        runs while the authority is pinned and must not reenter this store.
        An uncertain write is never retried and releases no mode receipt.
        """
        scope = _named(scope)
        if not callable(consume_factor):
            raise PermissionError(_DENIED)
        version, initial = self._store.load()
        started = self._store.now()
        binding, account, _, _ = self._access(initial, token, scope, started)
        try:
            actor, _ = _authenticated(initial, account["login"], _password(password))
            if actor != binding[1]:
                raise PermissionError()
        except (PermissionError, ValueError):
            raise PermissionError(_DENIED) from None
        credential = _credential(account)

        with self._store.pinned() as (observed, current):
            now = self._store.now()
            if observed != version or not started <= now < started + _CONFIRM_SECONDS:
                raise PermissionError(_DENIED)
            self._access(current, token, scope, now)
            try:
                factor, sequence = _record(consume_factor())
            except (PermissionError, TypeError, ValueError):
                raise PermissionError(_DENIED) from None
            confirmed = self._store.now()

        mode = secrets.token_urlsafe(32)
        expires = confirmed + _MODE_SECONDS

        def issue(state):
            now = self._store.now()
            active, account, ticket, access_end = self._access(state, token, scope, now)
            deadline = min(access_end, started + _CONFIRM_SECONDS)
            if active != binding or _credential(account) != credential or not started <= confirmed <= now < deadline:
                raise PermissionError(_DENIED)
            events = state.setdefault(_EVENTS, {}).setdefault(binding[1], {})
            if sequence <= events.get(factor, -1):
                raise PermissionError(_DENIED)
            events[factor] = sequence
            ticket[_MODE] = {"scope": scope, "binding": list(binding), "digest": _receipt(mode),
                             "credential": credential, "factor": factor, "window": [confirmed, expires]}
            return mode, (now, deadline)

        self._write(issue)
        self.check(token, scope, mode, factor=factor)
        return mode

    @classmethod
    def _mode_access(cls, state, token, scope, expected, factor, now):
        active, account, ticket, access_end = cls._access(state, token, scope, now)
        try:
            proof = ticket[_MODE]
            if (proof["scope"] != scope or proof["binding"] != list(active) or proof["factor"] != factor
                    or not secrets.compare_digest(proof["digest"], expected)
                    or proof["credential"] != _credential(account)):
                raise PermissionError()
            start, expires = window(*proof["window"])
            end = min(expires, access_end)
            if not start <= now < end:
                raise PermissionError()
            return active, end
        except (PermissionError, KeyError, TypeError, ValueError, OverflowError):
            raise PermissionError(_DENIED) from None

    @classmethod
    def _remaining(cls, state, token, scope, expected, factor, now):
        _, end = cls._mode_access(state, token, scope, expected, factor, now)
        return math.ceil(end - now)

    def check(self, token, scope, mode, *, factor):
        """Check every privileged request with the current trusted factor generation."""
        scope, expected, factor = _named(scope), _receipt(mode), _factor(factor)
        _, state = self._store.load()
        return self._remaining(state, token, scope, expected, factor, self._store.now())

    @classmethod
    def _session_access(cls, state, token, scope, factor, now):
        binding, _, _, end = cls._access(state, token, scope, now)
        try:
            portal_mfa_access(state, token, factor, now)
        except PermissionError:
            raise PermissionError(_DENIED) from None
        return binding, end

    def check_session(self, token, scope, *, factor):
        """Check an exact scope on the live, fully authenticated portal ticket."""
        scope, factor = _named(scope), _factor(factor)
        _, state = self._store.load()
        now = self._store.now()
        _, end = self._session_access(state, token, scope, factor, now)
        return math.ceil(end - now)

    @contextmanager
    def guard_session(self, token, scope, *, factor):
        """Pin the exact portal authority while a short, separate store action runs."""
        scope, factor = _named(scope), _factor(factor)
        with self._store.pinned() as (_, state):
            def recheck():
                now = self._store.now()
                _, end = self._session_access(state, token, scope, factor, now)
                return math.ceil(end - now)

            recheck()
            yield recheck

    def session_settings(self, default):
        """Read both active values and their policy revision from one snapshot."""
        _, state = self._store.load()
        policy = configured_session_policy(state, default)
        revision = state.get(NORMAL_SESSION_SETTINGS, {}).get("revision", 0)
        return {"idleSeconds": policy.idle_seconds, "maxSeconds": policy.max_seconds, "revision": revision}

    def change_session_settings(self, token, mode, *, factor, operation, revision, policy, confirm_only=False):
        """Commit one policy pair and its receipt under the current exact admin scope."""
        def access(state, now):
            return self._mode_access(state, token, SESSION_SETTINGS_SCOPE, _receipt(mode), _factor(factor), now)

        return self._change_session_settings(access, operation, revision, policy, confirm_only, portal_session=False)

    def change_session_settings_from_session(self, token, *, factor, operation, revision, policy, confirm_only=False):
        """Use the current portal session with the existing policy CAS and receipt."""
        def access(state, now):
            return self._session_access(state, token, SESSION_SETTINGS_SCOPE, _factor(factor), now)

        return self._change_session_settings(access, operation, revision, policy, confirm_only, portal_session=True)

    def _change_session_settings(self, access, operation, revision, policy, confirm_only, *, portal_session):
        if (type(operation) is not str or _OPERATION.fullmatch(operation) is None or operation == "0" * 32
                or type(revision) is not int or not 0 <= revision < _MAX_REVISION
                or type(policy) is not SessionPolicy or type(confirm_only) is not bool):
            raise ValueError("Invalid session settings request")
        with self._store.pinned_with_clock() as (generation, state, clock):
            now = clock()
            binding, end = access(state, now)
            current = state.get(NORMAL_SESSION_SETTINGS, {})
            operations = current.get("operations", {})
            owner_operation = [*binding[:2], operation]
            key = digest(json.dumps(owner_operation, separators=(",", ":")).encode())
            authorization = [binding[2]] if portal_session else []
            request = digest(json.dumps([*owner_operation, *authorization, revision, policy.idle_seconds,
                                         policy.max_seconds], separators=(",", ":")).encode())
            receipt = {"operation": operation, "revision": revision + 1, "receipt": request}
            if key in operations:
                if operations[key] != receipt or clock() >= end:
                    raise PermissionError(_DENIED)
                return receipt
            if confirm_only:
                raise SessionSettingsUnconfirmed("Session settings operation was not confirmed")
            if current.get("revision", 0) != revision:
                raise StaleSessionSettings("Session settings revision changed")
            state[NORMAL_SESSION_SETTINGS] = {"revision": revision + 1, "idle": policy.idle_seconds,
                "maximum": policy.max_seconds, "operations": operations | {key: receipt}}

        # The same generation guards the mode, grant, account and policy. SQL
        # evaluates the end bound after obtaining the writer lock.
        try:
            self._store.commit(generation, state, valid_during=(now, end))
        except (CommitWindowClosed, StaleGeneration):
            raise PermissionError(_DENIED) from None
        except (CommitNotApplied, CommitOutcomeUnknown):
            raise SessionSettingsUnconfirmed("Session settings operation was not confirmed") from None
        return receipt

    @contextmanager
    def guard(self, token, scope, mode, *, factor):
        """Pin authority during a short action in a separate store.

        Keep the external factor stable and call the yielded time check at the
        action boundary. The action must not reenter this authority store.
        """
        scope, expected, factor = _named(scope), _receipt(mode), _factor(factor)
        with self._store.pinned() as (_, state):
            def recheck():
                return self._remaining(state, token, scope, expected, factor, self._store.now())

            recheck()
            yield recheck

    def stop(self, token, scope, mode):
        """Remove only the matching current session's mode receipt."""
        scope, expected = _named(scope), _receipt(mode)

        def clear(state):
            try:
                resolve_session(state, token, self._store.now())
                ticket = state["sessions"][digest(token.encode())]
                proof = ticket.get(_MODE)
                if proof and proof["scope"] == scope and secrets.compare_digest(proof["digest"], expected):
                    del ticket[_MODE]
                    return True, None
            except (AttributeError, KeyError, PermissionError, TypeError, ValueError):
                pass
            return False, None

        return self._write(clear)
