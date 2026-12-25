"""Personal, single-use enrollment in a live local authority."""

from dataclasses import dataclass
from functools import wraps
import secrets
from uuid import uuid4

from .accounts import (
    _CREATION_REFERENCE, _creation_scope, _credential, _display_name, _login,
    _password, _pending_user_creations, UserCreationWriteNotApplied,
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
    def issue(self, token, scope, login, display_name, *, reference, confirmation, expires_at):
        """Return the sole private copy. Freshly authorized replacement invalidates the old one."""
        return self._change(token, scope, login, display_name, reference, confirmation,
                            revoke=False, expires_at=expires_at)

    @_neutral
    def revoke(self, token, scope, login, display_name, *, reference, confirmation):
        return self._change(token, scope, login, display_name, reference, confirmation,
                            revoke=True, expires_at=None)

    def _change(self, token, scope, login, display_name, reference, confirmation, *, revoke, expires_at):
        with self._admin(token) as admin_end:
            now = self._store.now()
            deadline = _deadline(now, admin_end)
            if not revoke:
                if _deadline(now, expires_at) > now + 86400:
                    raise PermissionError()
                deadline = min(deadline, expires_at)
                invitation = secrets.token_urlsafe(32)

            def change(_version, state, issuer, actor):
                binding = _binding(issuer, actor, scope, login, display_name)
                previous = _entry(state, reference, binding)
                if previous and previous["status"] == "activated":
                    raise PermissionError()
                if revoke:
                    if not previous or previous["status"] != "invited":
                        raise PermissionError()
                    record = dict(binding=binding, status="revoked")
                else:
                    end = min([expires_at, *_creator_window(state, binding, self._store.now())])
                    record = dict(binding=binding, status="invited", actor=uuid4().hex,
                                  verifier=digest(invitation.encode()), window=[now, end])
                state.setdefault("first_activations", {})[reference] = record

            self._accounts._commit_user_creation(token, scope, change, confirmation=confirmation,
                                                  deadline=deadline)
            return {"reference": reference, "status": "revoked"} if revoke else invitation

    @_neutral
    def status(self, token, scope, login, display_name, *, reference):
        """Resolve uncertain acknowledgements without replaying or disclosing a secret."""
        with self._admin(token) as end, self._store.pinned() as (_, state):
            now = self._store.now()
            _deadline(now, end)
            issuer, actor, _ = self._accounts._user_creation_authority(state, token, scope, now)
            record = _entry(state, reference, _binding(issuer, actor, scope, login, display_name))
            status = record["status"] if record else "pending"
            if status == "invited" and not record["window"][0] <= now < record["window"][1]:
                status = "expired"
            return {"reference": reference, "status": status}

    def _live(self, state, reference, invitation):
        if type(invitation) is not str or len(invitation) != 43:
            raise PermissionError()
        record = state["first_activations"][_opaque(reference)]
        binding = record["binding"]
        if (record["status"] != "invited" or not secrets.compare_digest(
                record["verifier"], digest(invitation.encode("ascii")))):
            raise PermissionError()
        _entry(state, reference, binding)
        now = self._store.now()
        start, end = window(*record["window"])
        if not start <= now < end:
            raise PermissionError()
        end = min([end, *_creator_window(state, binding, now)])
        return record, end

    @_neutral
    def inspect(self, reference, invitation):
        """Resolve a private enrollment target before preparing the recipient's factor."""
        with self._store.pinned() as (_, state):
            record, _ = self._live(state, reference, invitation)
            return state["issuer"], record["actor"]

    @_neutral
    def activate(self, reference, invitation, password, factor_response):
        _, snapshot = self._store.load()
        initial, end = self._live(snapshot, reference, invitation)
        credential = _credential(_password(password))
        now = self._store.now()
        actor = initial["actor"]
        challenge = ActivationChallenge(snapshot["issuer"], actor, reference, uuid4().hex,
                                        min(_deadline(now, end), now + 60))
        with self._factor(challenge, factor_response) as proof:
            if (type(proof) is not VerifiedActivationFactor or proof.challenge != challenge
                    or type(proof.sequence) is not int or not 0 <= proof.sequence < 2**63):
                raise PermissionError()
            factor_id = _opaque(proof.factor_id)
            expires = min(challenge.expires_at, _deadline(now, proof.expires_at))

            def enroll(version, state):
                record, current_end = self._live(state, reference, invitation)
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
