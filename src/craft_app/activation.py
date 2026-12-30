"""Personal, single-use enrollment in a live local authority."""

from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from functools import wraps
import secrets
from uuid import uuid4

from .accounts import (
    _CREATION_REFERENCE, _creation_operation, _creation_scope, _credential, _display_name, _login,
    _password, _pending_user_creations, _reserve_user_login, UserCreationWriteNotApplied,
    UserCreationWriteUnconfirmed,
)
from .authority import require_active_actor, window
from .service import digest


_DENIED = "Activation unavailable. Check the invitation with the account creator."


@dataclass(frozen=True)
class ActivationChallenge:
    issuer: str
    actor: str
    reference: str
    nonce: str
    expires_at: float


@dataclass(frozen=True)
class VerifiedActivationFactor:
    challenge: ActivationChallenge
    factor_id: str
    sequence: int
    expires_at: float


def _neutral(operation):
    @wraps(operation)
    def call(*args, **kwargs):
        try:
            return operation(*args, **kwargs)
        except (UserCreationWriteNotApplied, UserCreationWriteUnconfirmed):
            raise
        except Exception:
            raise PermissionError(_DENIED) from None
    return call


_UNSPECIFIED = object()


@contextmanager
def _write_pin(pin):
    """A pin's exit must not mask a possible write or suppress a denial."""
    committed = False
    uncertain = None
    try:
        with pin as proof:
            try:
                yield proof
                committed = True
            except UserCreationWriteUnconfirmed as error:
                uncertain = error
                raise
    except Exception:
        if uncertain is not None:
            raise uncertain from None
        if committed:
            raise UserCreationWriteUnconfirmed(
                "Activation acknowledgement failed. Check the current status before any new action."
            ) from None
        raise
    if uncertain is not None:
        raise uncertain from None
    if not committed:
        raise PermissionError()


def _opaque(value):
    if type(value) is not str or not _CREATION_REFERENCE.fullmatch(value):
        raise PermissionError()
    return value


def _deadline(now, end):
    if end is None:
        raise PermissionError()
    return window(now, end)[1]


def _binding(issuer, actor, scope, login, display_name):
    return dict(issuer=issuer, actor=actor, scope=_creation_scope(scope),
                login=_login(login), display_name=_display_name(display_name))


def _revision(record):
    if "revision" in record:
        return _opaque(record["revision"])
    # Old invitations have a unique prospective actor. Keep that identity private.
    return digest(("invitation-revision:" + _opaque(record["actor"])).encode())[:32]


def _entry(state, reference, binding):
    record = state.get("first_activations", {}).get(_opaque(reference))
    if record is not None and record["binding"] != binding:
        raise PermissionError()
    if record is None or record["status"] != "activated":
        if _pending_user_creations(state).get(reference) != binding:
            raise PermissionError()
    return record


def _creator_window(state, binding, now):
    actor = binding["actor"]
    require_active_actor(state, actor)
    if (binding["issuer"] != state["issuer"] or actor not in state["grants"]
            or state["local_accounts"][actor].get("admin_only")):
        raise PermissionError()
    grant = window(*state["user_creation_grants"][actor][binding["scope"]])
    access = window(*state.get("validity", {}).get(actor, [None, None]))
    for start, end in (grant, access):
        if (start is not None and now < start) or (end is not None and now >= end):
            raise PermissionError()
    return [end for _, end in (grant, access) if end is not None]


class FirstActivation:
    """Trusted server adapters hold independent approvals across the timed CAS.

    pin_admin(token) pins the authenticated administrator mode and yields its
    exclusive deadline. pin_factor(challenge, response) pins a privately
    enrolled, personal factor and yields VerifiedActivationFactor. Both use
    the authority clock. Neither callback may come from the client. The
    verifier owns durable factor material and reconciliation of orphaned
    enrollments. No method creates a session or sends an invitation.
    """

    def __init__(self, accounts, *, pin_admin=None, pin_factor=None):
        self._accounts = accounts
        self._store = accounts._rights.store
        self._admin = pin_admin
        self._factor = pin_factor

    @_neutral
    def issue(self, token, scope, login, display_name, *, reference, confirmation, expires_at,
              revision=None, previous_revision=_UNSPECIFIED, session_factor=None):
        """Return the sole private copy, invalidating any earlier invitation.

        The trusted adapter supplies a fresh, random revision per attempt and
        the revision it observed (explicit None if no invitation was live).
        After an uncertain acknowledgement compare status before a new action.
        """
        return self._change(token, scope, login, display_name, reference, confirmation,
                            revoke=False, expires_at=expires_at, previous_revision=previous_revision,
                            revision=uuid4().hex if revision is None else _opaque(revision), session_factor=session_factor)

    @_neutral
    def prepare_and_issue(self, token, scope, login, display_name, *, reference, confirmation,
                          expires_at, revision, session_factor=None):
        """Reserve an unused login and issue its first invitation with one confirmation.

        Keep the attempt's reference and revision before calling. On an uncertain
        outcome, read status for that exact request. It returns no invitation.
        """
        return self._change(token, scope, login, display_name, _opaque(reference), confirmation,
                            revoke=False, expires_at=expires_at, previous_revision=None,
                            revision=_opaque(revision), reserve=True, session_factor=session_factor)

    @_neutral
    def revoke(self, token, scope, login, display_name, *, reference, confirmation,
               previous_revision=_UNSPECIFIED, session_factor=None):
        return self._change(token, scope, login, display_name, reference, confirmation,
                            revoke=True, expires_at=None, previous_revision=previous_revision,
                            session_factor=session_factor)

    def _change(self, token, scope, login, display_name, reference, confirmation, *, revoke, expires_at,
                previous_revision, revision=None, reserve=False, session_factor=None):
        options = {}
        if session_factor is None:
            pin = self._admin(token)
        else:
            pin = nullcontext()
            action = "revoke" if revoke else "create" if reserve else "issue"
            operation = _creation_operation(action, reference, login, display_name, revision, previous_revision, expires_at)
            options = {"session_factor": session_factor, "operation": operation}

        with _write_pin(pin) as admin_end:
            now = self._store.now()
            deadline = _deadline(now, admin_end) if session_factor is None else None
            if not revoke:
                if _deadline(now, expires_at) > now + 86400:
                    raise PermissionError()
                deadline = expires_at if deadline is None else min(deadline, expires_at)
                invitation = secrets.token_urlsafe(32)

            def change(_version, state, issuer, actor):
                binding = _binding(issuer, actor, scope, login, display_name)
                if reserve:
                    _reserve_user_login(state, reference, binding)
                previous = _entry(state, reference, binding)
                if previous and previous["status"] == "activated":
                    raise PermissionError()
                current = None
                if previous and previous["status"] == "invited":
                    current = _revision(previous)
                if previous_revision is not _UNSPECIFIED and previous_revision != current:
                    raise PermissionError()
                if revoke:
                    if not previous or previous["status"] != "invited":
                        raise PermissionError()
                    record = dict(binding=binding, status="revoked")
                else:
                    if revision == current:
                        raise PermissionError()
                    end = min([expires_at, *_creator_window(state, binding, self._store.now())])
                    record = dict(binding=binding, status="invited", actor=uuid4().hex, revision=revision,
                                  verifier=digest(invitation.encode()), window=[now, end])
                state.setdefault("first_activations", {})[reference] = record
                if reserve:
                    return {"reference": reference, "status": "invited", "revision": revision, "expires_at": end}

            result = self._accounts._commit_user_creation(token, scope, change, confirmation=confirmation,
                                                            deadline=deadline, **options)
            if reserve:
                return {**result, "invitation": invitation}
            return {"reference": reference, "status": "revoked"} if revoke else invitation

    @_neutral
    def status(self, token, scope, login, display_name, *, reference, session_factor=None):
        """Resolve uncertain acknowledgements without replaying or disclosing a secret."""
        pin = self._admin(token) if session_factor is None else nullcontext()
        with pin as end, self._store.pinned() as (_, state):
            now = self._store.now()
            if session_factor is None:
                _deadline(now, end)
                issuer, actor, _ = self._accounts._user_creation_authority(state, token, scope, now)
            else:
                binding, _ = self._accounts._session_user_creation(state, token, scope, session_factor, now)
                issuer, actor = binding.issuer, binding.actor
            record = _entry(state, reference, _binding(issuer, actor, scope, login, display_name))
            status = record["status"] if record else "pending"
            if status == "invited" and not record["window"][0] <= now < record["window"][1]:
                status = "expired"
            result = {"reference": reference, "status": status}
            if status in ("invited", "expired"):
                result["revision"] = _revision(record)
            return result

    def _live(self, state, reference, invitation, scope):
        if type(invitation) is not str or len(invitation) != 43:
            raise PermissionError()
        record = state["first_activations"][_opaque(reference)]
        binding = record["binding"]
        if (record["status"] != "invited" or not secrets.compare_digest(
                record["verifier"], digest(invitation.encode("ascii")))):
            raise PermissionError()
        if scope is not None and _creation_scope(scope) != binding["scope"]:
            raise PermissionError()
        _entry(state, reference, binding)
        now = self._store.now()
        start, end = window(*record["window"])
        if not start <= now < end:
            raise PermissionError()
        end = min([end, *_creator_window(state, binding, now)])
        return record, end

    @_neutral
    def inspect(self, reference, invitation, *, scope=None, include_login=False):
        """Resolve a private enrollment target before preparing the recipient's factor."""
        with self._store.pinned() as (_, state):
            record, _ = self._live(state, reference, invitation, scope)
            identity = (state["issuer"], record["actor"])
            return (*identity, record["binding"]["login"]) if include_login is True else identity

    @_neutral
    def activate(self, reference, invitation, password, factor_response, *, scope=None):
        _, snapshot = self._store.load()
        initial, end = self._live(snapshot, reference, invitation, scope)
        credential = _credential(_password(password))
        now = self._store.now()
        actor = initial["actor"]
        challenge = ActivationChallenge(snapshot["issuer"], actor, reference, uuid4().hex,
                                        min(_deadline(now, end), now + 60))
        with _write_pin(self._factor(challenge, factor_response)) as proof:
            if (type(proof) is not VerifiedActivationFactor or proof.challenge != challenge
                    or type(proof.sequence) is not int or not 0 <= proof.sequence < 2**63):
                raise PermissionError()
            factor_id = _opaque(proof.factor_id)
            expires = min(challenge.expires_at, _deadline(now, proof.expires_at))

            def enroll(version, state):
                record, current_end = self._live(state, reference, invitation, scope)
                accounts = state["local_accounts"]
                if (record != initial or actor in accounts or actor in state["grants"]
                        or any(entry.get("activation_factor", {}).get("id") == factor_id
                               for entry in accounts.values())):
                    raise PermissionError()
                pending = state["pending_user_creations"].pop(reference)
                if any(entry["login"] == pending["login"] for entry in accounts.values()):
                    raise PermissionError()
                self._accounts._rights._set_grants(version, state, actor, [])
                accounts[actor] = dict(login=pending["login"], display_name=pending["display_name"],
                                       password=credential, activation_factor={
                                           "id": factor_id, "last_event": proof.sequence})
                state["first_activations"][reference] = dict(binding=pending, status="activated",
                                                              actor=actor)
                return {"reference": reference, "status": "activated"}, (now, min(expires, current_end))

            return self._accounts._write_user_creation(enroll)
