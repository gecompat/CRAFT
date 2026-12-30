"""Local account operations for a trusted launcher using the live authority."""

import json
from math import ceil
import re
import secrets
from threading import Lock
from uuid import uuid4

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .authority import (
    identifier, portal_mfa_access, require_active_actor, resolve_session, session_window, window,
)
from .creation_confirmation import UserCreationBinding, UserCreationChallenge, VerifiedFactorEvent
from .departure import DepartureScope, analyze, validate_request
from .os_identity import native_os_identity, native_recovery_host
from .remembered_browser import invalidate_remembered_browsers
from .service import _authority, digest
from .store import CommitNotApplied, CommitWindowClosed, StaleGeneration


_LOGIN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
_CREATION_REFERENCE = re.compile(r"[0-9a-f]{32}")
_PASSWORD_WORK = Lock()
_USER_CREATION_DENIED = "User creation was not authorized. Check the session and creation permission."
_USER_CREATION_CONFIRMATION = "user_creation_confirmation"
_USER_CREATION_FRESHNESS_SECONDS = 60


class UserCreationWriteNotApplied(RuntimeError):
    """The confirmation write did not take effect."""


class UserCreationWriteUnconfirmed(RuntimeError):
    """The confirmation write may have taken effect and must not be replayed."""


def _login(value):
    if type(value) is not str or not _LOGIN.fullmatch(value):
        raise ValueError("Invalid local login name")
    return value.lower()


def _display_name(value):
    if (type(value) is not str or not 1 <= len(value) <= 128
            or not value.isprintable() or value != value.strip()):
        raise ValueError("Invalid display name")
    return value


def _pending_user_creations(state):
    pending = state.get("pending_user_creations", {})
    if type(pending) is not dict:
        raise PermissionError(_USER_CREATION_DENIED)
    return pending


def _local_login_taken(state, name):
    try:
        return (any(entry["login"] == name for entry in state.get("local_accounts", {}).values())
                or any(entry["login"] == name for entry in _pending_user_creations(state).values()))
    except (KeyError, TypeError, AttributeError):
        raise PermissionError(_USER_CREATION_DENIED) from None


def _reserve_user_login(state, reference, binding):
    pending = _pending_user_creations(state)
    if (reference in pending or reference in state.get("first_activations", {})
            or _local_login_taken(state, binding["login"])):
        raise PermissionError(_USER_CREATION_DENIED)
    pending[reference] = binding
    state["pending_user_creations"] = pending


def _creation_scope(value):
    scope = identifier(value)
    if len(scope) > 128 or not scope.isprintable() or scope == "*":
        raise ValueError("An exact user creation scope is required")
    return scope


def _confirmation_digest(confirmation):
    if type(confirmation) is not str or not confirmation.isascii() or not 1 <= len(confirmation) <= 64:
        raise PermissionError(_USER_CREATION_DENIED)
    return digest(confirmation.encode())


def _creation_operation(action, reference, login, display_name, revision=None, previous_revision=None, expires_at=None):
    def opaque(value):
        return type(value) is str and _CREATION_REFERENCE.fullmatch(value) is not None

    if not opaque(reference):
        raise ValueError("Invalid user creation reference")
    if action in ("create", "issue"):
        if (not opaque(revision) or revision == previous_revision or expires_at is None
                or previous_revision is not None and (action != "issue" or not opaque(previous_revision))):
            raise ValueError("Invalid invitation revision")
        window(None, expires_at)
    elif action == "revoke":
        if revision is not None or not opaque(previous_revision) or expires_at is not None:
            raise ValueError("Invalid invitation withdrawal")
    elif action != "prepare" or any(value is not None for value in (revision, previous_revision, expires_at)):
        raise ValueError("Invalid user creation operation")
    return digest(json.dumps([action, reference, _login(login), _display_name(display_name),
                              revision, previous_revision, expires_at], separators=(",", ":")).encode("ascii"))


def _password(value):
    if type(value) is not str or not 15 <= len(value) <= 1024:
        raise ValueError("Use a password of at least 15 characters and at most 1024 UTF-8 bytes")
    try:
        data = value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("Invalid password encoding") from None
    if len(data) > 1024:
        raise ValueError("Password exceeds 1024 UTF-8 bytes")
    return data


def _scrypt(salt):
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1)


def _credential(password):
    salt = secrets.token_bytes(16)
    with _PASSWORD_WORK:
        tag = _scrypt(salt).derive(password)
    return {"scheme": "scrypt-1", "salt": salt.hex(), "tag": tag.hex()}


def _authenticated(state, name, password):
    matches = [(actor, account) for actor, account in state.get("local_accounts", {}).items()
               if account["login"] == name]
    actor, account = matches[0] if len(matches) == 1 else (None, None)
    try:
        salt, tag = bytes(16), bytes(32)
        if account is not None:
            credential = account["password"]
            if credential["scheme"] != "scrypt-1":
                raise ValueError()
            salt, tag = bytes.fromhex(credential["salt"]), bytes.fromhex(credential["tag"])
            if len(salt) != 16 or len(tag) != 32:
                raise ValueError()
        with _PASSWORD_WORK:
            _scrypt(salt).verify(password, tag)
    except (InvalidKey, KeyError, TypeError, ValueError):
        raise PermissionError("Local sign-in denied") from None
    if actor is None:
        raise PermissionError("Local sign-in denied")
    require_active_actor(state, actor)
    return actor, account


class LocalAccounts:
    """Use the same live Rights instance as the local catalog and its clients.

    A trusted platform adapter may return (authority instance, stable subject)
    for the current authenticated OS caller. A missing proof disables that path.
    User creation factor verification is a separate trusted dependency bound
    at construction. An unconfigured verifier cannot issue confirmations.
    """

    def __init__(self, rights, *, verified_os_identity=None, verify_user_creation_factor=None):
        self._rights = rights
        self._verified_os_identity = verified_os_identity
        self._verify_user_creation_factor = verify_user_creation_factor

    @classmethod
    def for_launcher(cls, rights):
        """Enable native proof only in a local process launched by the user."""
        return cls(rights, verified_os_identity=native_os_identity)

    def _commit(self, operation):
        for _ in range(5):
            version, state = self._rights.store.load()
            result = operation(version, state)
            try:
                self._rights.store.commit(version, state)
            except RuntimeError:
                continue
            return result
        raise RuntimeError("Could not confirm local account operation")

    def set_user_creation(self, actor, scope, *, enabled, valid_from=None, valid_until=None):
        """Set one users:create grant through a trusted authority writer.

        Like Rights.change, this is a privileged, in-process configuration API.
        The caller must already be authorized to change the authority store.
        An application session or an administrator-mode confirmation does not
        authorize calling it. It is not exposed through any client.
        """
        actor = identifier(actor)
        scope = _creation_scope(scope)
        bounds = window(valid_from, valid_until)
        if type(enabled) is not bool or (not enabled and bounds != [None, None]):
            raise ValueError("Use an explicit user creation grant or withdrawal")

        def update(_version, state):
            _authority(state)
            account = state.get("local_accounts", {}).get(actor)
            if account is None or actor not in state["grants"]:
                raise PermissionError("A confirmed local account is required")
            grants = state.get("user_creation_grants", {})
            scopes = grants.get(actor, {})
            if enabled:
                require_active_actor(state, actor)
                if account.get("admin_only"):
                    raise PermissionError("A regular local account is required")
                if scopes.get(scope) == bounds:
                    return
                scopes[scope] = bounds
                grants[actor] = scopes
                state["user_creation_grants"] = grants
            elif scope in scopes:
                del scopes[scope]
                if not scopes:
                    del grants[actor]
                if not grants:
                    del state["user_creation_grants"]
            else:
                return
            for session, ticket in state.get("sessions", {}).items():
                proof = ticket.get(_USER_CREATION_CONFIRMATION, {})
                if proof.get("binding", ())[:5] == [state["issuer"], actor, session, "users:create", scope]:
                    del ticket[_USER_CREATION_CONFIRMATION]
            for invitation in state.get("first_activations", {}).values():
                binding = invitation["binding"]
                if (invitation["status"] == "invited" and binding["actor"] == actor
                        and binding["scope"] == scope):
                    invitation.clear()
                    invitation.update(binding=binding, status="revoked")
            state["revision"] += 1

        self._commit(update)

    def set_user_creation_factor(self, actor, factor_id, *, enabled):
        """Bind or retire one opaque factor through a trusted authority writer.

        Factor credentials stay with the verifier. A retired binding cannot be
        reactivated. Replacement and enrollment are separate workflows.
        """
        actor, factor_id = identifier(actor), identifier(factor_id)
        if type(enabled) is not bool or len(factor_id) > 128 or not factor_id.isprintable():
            raise ValueError("An explicit user creation factor binding is required")

        def update(_version, state):
            _authority(state)
            if actor not in state.get("local_accounts", {}) or actor not in state["grants"]:
                raise PermissionError("A confirmed local account is required")
            factors = state.get("user_creation_factors", {})
            previous = factors.get(actor)
            if enabled:
                require_active_actor(state, actor)
                if previous is not None:
                    if previous["id"] == factor_id and previous["active"] is True:
                        return
                    raise PermissionError("User creation factor enrollment requires a new binding workflow")
                factors[actor] = {"id": factor_id, "active": True, "last_event": -1}
                state["user_creation_factors"] = factors
            else:
                if previous is None or previous["id"] != factor_id or type(previous["active"]) is not bool:
                    raise PermissionError("User creation factor binding could not be confirmed")
                if not previous["active"]:
                    return
                previous["active"] = False
            state["revision"] += 1

        self._commit(update)

    def _user_creation_authority(self, state, token, scope, now):
        try:
            actor, _, issuer, _ = resolve_session(state, token, now)
            account = state["local_accounts"][actor]
            grant_start, grant_end = window(*state["user_creation_grants"][actor][_creation_scope(scope)])
            access_start, access_end = window(*state.get("validity", {}).get(actor, [None, None]))
            ticket = state["sessions"][digest(token.encode())]
            last, issued = ticket["last"], ticket["start"]
            start = max(bound for bound in (last, issued, grant_start, access_start) if bound is not None)
            end = min(bound for bound in (*session_window(ticket), grant_end, access_end) if bound is not None)
            start, end = window(start, end)
            if account.get("admin_only") or not start <= now < end:
                raise PermissionError()
            return issuer, actor, (start, end)
        except (PermissionError, AttributeError, KeyError, TypeError, ValueError, OverflowError):
            raise PermissionError(_USER_CREATION_DENIED) from None

    @staticmethod
    def _user_creation_binding(state, token, scope, issuer, actor):
        try:
            factor = state["user_creation_factors"][actor]
            last_event = factor["last_event"]
            if factor["active"] is not True or type(last_event) is not int or not -1 <= last_event < 2**63:
                raise PermissionError()
            binding = UserCreationBinding(issuer, actor, digest(token.encode()), "users:create",
                                          scope, identifier(factor["id"]))
            return binding, factor
        except (PermissionError, KeyError, TypeError, ValueError):
            raise PermissionError(_USER_CREATION_DENIED) from None

    def _session_user_creation(self, state, token, scope, factor, now):
        issuer, actor, bounds = self._user_creation_authority(state, token, scope, now)
        try:
            portal_mfa_access(state, token, factor, now)
        except (KeyError, PermissionError, TypeError):
            raise PermissionError(_USER_CREATION_DENIED) from None
        return UserCreationBinding(issuer, actor, digest(token.encode()), "users:create", scope, factor), bounds

    def check_user_creation_session(self, token, scope, *, factor):
        """Return the remaining time on the same live creation authorization."""
        store = self._rights.store
        _, state = store.load()
        now = store.now()
        _, (_, end) = self._session_user_creation(state, token, scope, factor, now)
        return ceil(end - now)

    def confirm_user_creation_from_session(self, token, scope, login, display_name, *, factor, action, reference,
                                           revision=None, previous_revision=None, expires_at=None):
        """Issue one operation approval from the fully authenticated portal session."""
        try:
            operation = _creation_operation(action, reference, login, display_name, revision, previous_revision, expires_at)
        except ValueError:
            raise PermissionError(_USER_CREATION_DENIED) from None
        confirmation = secrets.token_urlsafe(32)
        store = self._rights.store

        def issue(_version, state):
            now = store.now()
            binding, (_, end) = self._session_user_creation(state, token, scope, factor, now)
            expires = min(end, now + _USER_CREATION_FRESHNESS_SECONDS)
            ticket = state["sessions"][binding.session]
            ticket[_USER_CREATION_CONFIRMATION] = {
                "digest": _confirmation_digest(confirmation), "binding": list(binding),
                "operation": operation, "window": [now, expires],
            }
            return confirmation, (now, expires)

        return self._write_user_creation(issue)

    def confirm_user_creation(self, token, scope, password, factor_response):
        """Issue a one-use confirmation after fresh password and factor verification.

        The configured verifier receives (challenge, factor_response) and must
        return a VerifiedFactorEvent. Scope comes from the trusted caller.
        """
        verifier = self._verify_user_creation_factor
        if not callable(verifier):
            raise PermissionError(_USER_CREATION_DENIED)
        store = self._rights.store
        _, state = store.load()
        started = store.now()
        issuer, actor, _ = self._user_creation_authority(state, token, scope, started)
        binding, _ = self._user_creation_binding(state, token, scope, issuer, actor)
        account = state["local_accounts"][actor]
        try:
            authenticated, _ = _authenticated(state, account["login"], _password(password))
            if authenticated != actor:
                raise PermissionError()
        except (PermissionError, ValueError):
            raise PermissionError(_USER_CREATION_DENIED) from None
        challenge = UserCreationChallenge(binding, uuid4().hex, started + _USER_CREATION_FRESHNESS_SECONDS)
        try:
            event = verifier(challenge, factor_response)
        except Exception:
            raise PermissionError(_USER_CREATION_DENIED) from None
        try:
            if (type(event) is not VerifiedFactorEvent or event.challenge != challenge
                    or type(event.sequence) is not int or not 0 <= event.sequence < 2**63):
                raise PermissionError()
            _, event_end = window(started, event.expires_at)
            deadline = min(challenge.expires_at, event_end)
        except (PermissionError, TypeError, ValueError, OverflowError):
            raise PermissionError(_USER_CREATION_DENIED) from None
        confirmation = secrets.token_urlsafe(32)

        def issue(_version, current):
            now = store.now()
            issuer, actor, (start, end) = self._user_creation_authority(current, token, scope, now)
            active_binding, factor = self._user_creation_binding(current, token, scope, issuer, actor)
            expires = min(end, deadline)
            if (active_binding != binding or event.sequence <= factor["last_event"]
                    or current["local_accounts"][actor].get("password") != account.get("password")
                    or not max(start, started) <= now < expires):
                raise PermissionError(_USER_CREATION_DENIED)
            factor["last_event"] = event.sequence
            ticket = current["sessions"][binding.session]
            ticket[_USER_CREATION_CONFIRMATION] = {
                "digest": digest(confirmation.encode()), "binding": list(binding),
                "event": event.sequence, "window": [now, expires],
            }
            return confirmation, (now, expires)

        return self._write_user_creation(issue)

    def revoke_user_creation_confirmation(self, token, confirmation):
        """Cancel the exact outstanding confirmation in the current session."""
        expected = _confirmation_digest(confirmation)

        def revoke(_version, state):
            try:
                resolve_session(state, token, self._rights.store.now())
                ticket = state["sessions"][digest(token.encode())]
                proof = ticket.get(_USER_CREATION_CONFIRMATION)
                if proof and secrets.compare_digest(proof["digest"], expected):
                    del ticket[_USER_CREATION_CONFIRMATION]
            except (PermissionError, KeyError, TypeError, ValueError):
                raise PermissionError(_USER_CREATION_DENIED) from None

        self._commit(revoke)

    def _prepare_user_creation(self, token, scope, prepare):
        """Compose a trusted prepared write with current scoped account authority."""
        def authorize(state):
            return self._user_creation_authority(state, token, scope, self._rights.store.now())

        def guarded(version, state):
            issuer, actor, bounds = authorize(state)
            result = prepare(version, state, issuer, actor)
            if authorize(state) != (issuer, actor, bounds):
                raise PermissionError(_USER_CREATION_DENIED)
            return result, bounds

        return guarded

    def _write_user_creation(self, prepare):
        store = self._rights.store
        for _ in range(5):
            version, state = store.load()
            result, valid_during = prepare(version, state)
            try:
                store.commit(version, state, valid_during=valid_during)
            except StaleGeneration:
                continue
            except CommitWindowClosed:
                raise PermissionError(_USER_CREATION_DENIED) from None
            except CommitNotApplied:
                break
            except Exception:
                raise UserCreationWriteUnconfirmed(
                    "The user creation confirmation change could not be verified and may have been saved. "
                    "Check the outcome with a trusted operator before trying again."
                ) from None
            return result
        raise UserCreationWriteNotApplied(
            "The user creation confirmation change was not saved. Check the current session before starting again."
        ) from None

    def _commit_user_creation(self, token, scope, prepare, *, confirmation=None, deadline=None,
                              session_factor=None, operation=None):
        """Consume a live confirmation and publish the trusted prepared write together."""
        expected = _confirmation_digest(confirmation)

        def consume(version, state, issuer, actor):
            store = self._rights.store
            if session_factor is None:
                binding, factor = self._user_creation_binding(state, token, scope, issuer, actor)
            else:
                binding, _ = self._session_user_creation(state, token, scope, session_factor, store.now())
            ticket = state["sessions"][binding.session]
            try:
                record = ticket[_USER_CREATION_CONFIRMATION]
                if record["binding"] != list(binding) or not secrets.compare_digest(record["digest"], expected):
                    raise PermissionError()
                if session_factor is None:
                    sequence = record["event"]
                    if type(sequence) is not int or not 0 <= sequence <= factor["last_event"]:
                        raise PermissionError()
                elif operation is None or record.get("operation") != operation:
                    raise PermissionError()
                start, end = window(*record["window"])
                if not start <= store.now() < end:
                    raise PermissionError()
            except (PermissionError, KeyError, TypeError, ValueError, OverflowError):
                raise PermissionError(_USER_CREATION_DENIED) from None
            del ticket[_USER_CREATION_CONFIRMATION]
            result = prepare(version, state, issuer, actor)
            if session_factor is not None:
                current, _ = self._session_user_creation(state, token, scope, session_factor, store.now())
                if current != binding:
                    raise PermissionError(_USER_CREATION_DENIED)
            return result, (start, end)

        scoped = self._prepare_user_creation(token, scope, consume)

        def bounded(version, state):
            (result, (confirmed, expires)), (start, end) = scoped(version, state)
            if deadline is not None:
                end = min(end, deadline)
                if self._rights.store.now() >= end:
                    raise PermissionError(_USER_CREATION_DENIED)
            return result, (max(confirmed, start), min(expires, end))

        return self._write_user_creation(bounded)

    def prepare_user_account(self, token, scope, login, display_name, *, reference, confirmation=None, session_factor=None):
        """Reserve a local login with one confirmation, without creating an account.

        The trusted caller supplies the exact scope and a stable, opaque operation
        reference (32 lowercase hex characters). With no confirmation this call
        only checks the status of the exact request under current scoped authority.
        This API requires an authority whose login writers honor pending reservations.
        """
        try:
            scope = _creation_scope(scope)
            name, display_name = _login(login), _display_name(display_name)
            if type(reference) is not str or not _CREATION_REFERENCE.fullmatch(reference):
                raise ValueError()
        except ValueError:
            raise PermissionError(_USER_CREATION_DENIED) from None

        store = self._rights.store

        def binding(issuer, actor):
            return {"issuer": issuer, "actor": actor, "scope": scope,
                    "login": name, "display_name": display_name}

        def receipt():
            with store.pinned() as (_, state):
                now = store.now()
                if session_factor is None:
                    issuer, actor, _ = self._user_creation_authority(state, token, scope, now)
                else:
                    creator, _ = self._session_user_creation(state, token, scope, session_factor, now)
                    issuer, actor = creator.issuer, creator.actor
                pending = _pending_user_creations(state)
                if reference not in pending:
                    return None
                if pending[reference] != binding(issuer, actor):
                    raise PermissionError(_USER_CREATION_DENIED)
                return {"reference": reference, "status": "pending"}

        def reserve(_version, proposed, issuer, actor):
            _reserve_user_login(proposed, reference, binding(issuer, actor))

        existing = receipt()
        if existing is not None:
            return existing
        if confirmation is None:
            raise PermissionError(_USER_CREATION_DENIED)
        options = {}
        if session_factor is not None:
            options = {"session_factor": session_factor,
                       "operation": _creation_operation("prepare", reference, name, display_name)}
        try:
            self._commit_user_creation(token, scope, reserve, confirmation=confirmation, **options)
        except (PermissionError, RuntimeError) as write_error:
            # Only an exact current receipt can resolve a concurrent completion
            # or a lost acknowledgement. Preserve the write outcome otherwise.
            try:
                existing = receipt()
            except PermissionError:
                raise
            except Exception:
                raise write_error from None
            if existing is None:
                raise
            return existing
        existing = receipt()
        if existing is None:
            raise RuntimeError("Could not confirm account preparation. Check the operation status with the same reference.")
        return existing

    def provision(self, login, display_name, password, *, first=False, separate_admin=False,
                  enable_recovery=False, admin=None):
        """Trusted operator setup. Create a stable actor with no document grants."""
        if (separate_admin or enable_recovery) and not first:
            raise ValueError("Recovery and a separate administrator require first setup")
        if first and admin is not None:
            raise ValueError("First setup cannot use a prior administrator")
        recovery_host = self._recovery_host() if enable_recovery else None
        admin_credentials = self._credentials(*admin) if admin is not None else None
        name = _login(login)
        display_name = _display_name(display_name)
        credential = _credential(_password(password))
        actor = uuid4().hex

        def enroll(version, state):
            if admin_credentials is not None:
                self._administrator(state, *admin_credentials)
            accounts = state.setdefault("local_accounts", {})
            if (first and accounts) or _local_login_taken(state, name):
                raise ValueError("Local account already exists")
            if actor in accounts or actor in state.get("grants", {}):
                raise RuntimeError("Could not allocate a local account identity")
            self._rights._set_grants(version, state, actor, [])
            accounts[actor] = {"login": name, "display_name": display_name, "password": credential}
            if first:
                accounts[actor].update(administrator=True, admin_only=bool(separate_admin))
            if recovery_host is not None:
                state["local_recovery_host"] = recovery_host
                self._record_recovery(state, actor, "enable")
            return actor

        return self._commit(enroll)

    @staticmethod
    def _credentials(login, password):
        try:
            return _login(login), _password(password)
        except ValueError:
            raise PermissionError("Local sign-in denied") from None

    def sign_in(self, login, password, *, replace=None, session_policy=None):
        """Verify a local password and optionally replace the launcher's active session."""
        name, password = self._credentials(login, password)

        def authenticate(_version, state):
            actor, account = _authenticated(state, name, password)
            if account.get("admin_only"):
                raise PermissionError("Local sign-in denied")
            if replace is not None:
                previous, *_ = resolve_session(state, replace, self._rights.store.now())
                if previous not in state["local_accounts"]:
                    raise PermissionError("Local session required")
                self._rights._end_session(state, digest(replace.encode("utf-8")))
            return self._rights._issue_session(state, actor, session_policy=session_policy)

        return self._commit(authenticate)

    def _os_anchor(self):
        try:
            proof = self._verified_os_identity()
            if (type(proof) is not tuple or len(proof) != 2 or not all(
                    type(value) is str and 0 < len(value) <= 512 and value.isprintable()
                    and value == value.strip() for value in proof)):
                raise ValueError()
            return digest(json.dumps(proof, ensure_ascii=True).encode("ascii"))
        except Exception:
            raise PermissionError("Confirmed operating system identity required") from None

    @staticmethod
    def _revoke_account_sessions(state, actor):
        invalidate_remembered_browsers(state, actor)
        sessions = state.get("sessions", {})
        for ticket in [ticket for ticket, session in sessions.items() if session["actor"] == actor]:
            del sessions[ticket]

    def link_os(self, login, password, *, replace_link=False):
        """Link or resume the exact verified OS identity after fresh password verification."""
        name, password = self._credentials(login, password)

        def link(_version, state):
            actor, account = _authenticated(state, name, password)
            if account.get("admin_only") or "activation_factor" in account:
                raise PermissionError("Operating system sign-in unavailable")
            anchor = self._os_anchor()
            changed = account.get("os_anchor", anchor) != anchor
            if ((changed and not replace_link) or any(other != actor
                    and entry.get("os_anchor") == anchor
                    for other, entry in state["local_accounts"].items())):
                raise PermissionError("Conflicting operating system identity")
            if changed:
                self._revoke_account_sessions(state, actor)
            account.update(os_anchor=anchor, automatic=True)

        self._commit(link)

    def sign_in_from_os(self, *, session_policy=None):
        """Issue a session only for one confirmed and actively linked OS identity."""
        def authenticate(_version, state):
            anchor = self._os_anchor()
            matches = [(actor, account) for actor, account in state.get("local_accounts", {}).items()
                       if account.get("os_anchor") == anchor]
            if (len(matches) != 1 or matches[0][1].get("automatic") is not True
                    or matches[0][1].get("admin_only")):
                raise PermissionError("Operating system sign-in unavailable")
            return self._rights._issue_session(state, matches[0][0], session_policy=session_policy)

        return self._commit(authenticate)

    @staticmethod
    def _administrator(state, login, password):
        actor, account = _authenticated(state, login, password)
        if account.get("administrator") is not True:
            raise PermissionError("Confirmed local administrator required")
        return actor

    def analyze_departure(self, login, *, mode, admin, membership=None, adapters=None,
                          expected_modules=None):
        """Read departure reports against an optional trusted module inventory."""
        name = _login(login)
        membership = validate_request(mode, membership)
        credentials = self._credentials(*admin)
        _, state = self._rights.store.load()
        _authority(state)
        self._administrator(state, *credentials)
        actor = next((actor for actor, account in state["local_accounts"].items()
                      if account["login"] == name), None)
        if actor is None or actor not in state["grants"]:
            raise ValueError("Unknown local account")
        scope = DepartureScope(actor, mode, membership, state["revision"],
                               actor in state.get("blocked_actors", []))
        report = analyze(state, scope, {} if adapters is None else adapters,
                         expected_modules=expected_modules)
        _, current = self._rights.store.load()
        if (current.get("issuer"), current.get("revision")) != (state["issuer"], scope.revision):
            raise RuntimeError("Authority changed during departure analysis")
        self._administrator(current, *credentials)
        return report

    def _change_access(self, login, admin, change):
        name = _login(login)
        credentials = self._credentials(*admin)

        for _ in range(5):
            version, state = self._rights.store.load()
            _authority(state)
            self._administrator(state, *credentials)
            accounts = state["local_accounts"]
            actor = next((actor for actor, account in accounts.items()
                          if account["login"] == name), None)
            if actor is None or actor not in state["grants"]:
                raise ValueError("Unknown local account")
            if not change(state, accounts, actor):
                return False
            state["revision"] += 1
            try:
                self._rights.store.commit(version, state)
            except RuntimeError:
                continue
            return True
        raise RuntimeError("Could not confirm local access change")

    def block(self, login, *, admin):
        """Block a local account and remove all of its sessions in one write."""
        def change(state, accounts, actor):
            blocked = state.get("blocked_actors", [])
            if actor in blocked:
                return False
            if accounts[actor].get("administrator") is True and not any(
                    other != actor and other in state["grants"] and other not in blocked
                    and account.get("administrator") is True
                    for other, account in accounts.items()):
                raise PermissionError("Cannot block the last local administrator")
            state["blocked_actors"] = sorted([*blocked, actor])
            accounts[actor]["automatic"] = False
            self._revoke_account_sessions(state, actor)
            return True

        return self._change_access(login, admin, change)

    def remove_membership(self, login, group, *, admin):
        """Remove one existing group membership, preserving all other grants."""
        name = identifier(group)

        def change(state, _accounts, actor):
            memberships = state.get("memberships", {})
            groups = memberships.get(actor, [])
            if name not in groups:
                return False
            memberships[actor] = [item for item in groups if item != name]
            return True

        return self._change_access(login, admin, change)

    @staticmethod
    def _recovery_host():
        return digest(native_recovery_host().encode("ascii"))

    def enable_admin_recovery(self, login, password, *, adopt_legacy_admin=False):
        """Bind recovery to this elevated host and an existing local administrator."""
        host = self._recovery_host()
        name, password = self._credentials(login, password)

        def enroll(_version, state):
            _authority(state)
            actor, account = _authenticated(state, name, password)
            accounts = state["local_accounts"]
            if account.get("administrator") is not True:
                if not adopt_legacy_admin or any(
                        entry.get("administrator") is True for entry in accounts.values()):
                    raise PermissionError("Confirmed local administrator required")
                invalidate_remembered_browsers(state, actor)
                account["administrator"] = True
            if state.get("local_recovery_host", host) != host:
                raise PermissionError("Recovery is bound to another installation host")
            state["local_recovery_host"] = host
            self._record_recovery(state, actor, "enable")

        self._commit(enroll)

    def _record_recovery(self, state, actor, action):
        state.setdefault("local_recovery_events", []).append({
            "actor": actor, "action": action, "time": self._rights.store.now(),
        })

    def recover_admin(self, login, new_password):
        """Restore administrative operations through the enrolled OS host."""
        host = self._recovery_host()
        name = _login(login)
        password = _password(new_password)
        credential = None

        def recover(_version, state):
            nonlocal credential
            _authority(state)
            if state.get("local_recovery_host") != host:
                raise PermissionError("Administrative recovery unavailable on this installation host")
            matches = [(actor, account) for actor, account in state.get("local_accounts", {}).items()
                       if account["login"] == name and account.get("administrator") is True]
            if len(matches) != 1:
                raise PermissionError("Designated local administrator required")
            actor, account = matches[0]
            require_active_actor(state, actor)
            if actor not in state["grants"]:
                raise PermissionError("Unconfirmed administrator identity")
            if credential is None:
                credential = _credential(password)
            account.update(password=credential, admin_only=True, automatic=False)
            self._revoke_account_sessions(state, actor)
            self._record_recovery(state, actor, "recover")
            return actor

        return self._commit(recover)
