"""One exact, operator-approved first activation in an existing live authority."""

from dataclasses import dataclass
import re
from uuid import uuid4

from .accounts import _creation_scope, _credential, _display_name, _local_login_taken, _login, _password
from .activation import ActivationChallenge, VerifiedActivationFactor, _deadline, _neutral, _opaque, _write_pin
from .authority import require_active_actor, window


@dataclass(frozen=True)
class OperatorActivationGrant:
    """The exact recipient, authority generation and window a trusted operator approved."""

    issuer: str
    actor: str
    reference: str
    scope: str
    login: str
    display_name: str
    approval_sha256: str
    generation: int
    issued_at: float
    valid_until: float

    def __post_init__(self):
        if (any(_opaque(value) == "0" * 32 for value in (self.issuer, self.actor, self.reference))
                or self.issuer == self.actor or _creation_scope(self.scope) != self.scope
                or _login(self.login) != self.login or _display_name(self.display_name) != self.display_name
                or type(self.approval_sha256) is not str or not re.fullmatch(r"[a-f0-9]{64}", self.approval_sha256)
                or self.approval_sha256 == "0" * 64 or type(self.generation) is not int or self.generation < 1
                or any(bound is None for bound in window(self.issued_at, self.valid_until)) or self.issued_at <= 0):
            raise ValueError("Invalid operator activation grant")


def _record(grant, factor_id):
    return {"binding": {"issuer": grant.issuer, "scope": grant.scope,
                        "login": grant.login, "display_name": grant.display_name},
            "status": "activated", "actor": grant.actor,
            "operator": {"schema": 1, "approval_sha256": grant.approval_sha256,
                         "generation": grant.generation, "window": [grant.issued_at, grant.valid_until],
                         "factor": factor_id}}


def _unused(state, version, grant, now):
    activations = state.get("first_activations", {})
    require_active_actor(state, grant.actor)
    if (version != grant.generation or state["issuer"] != grant.issuer or not grant.issued_at <= now < grant.valid_until
            or grant.actor in state["local_accounts"] or grant.actor in state["grants"]
            or grant.reference in activations or grant.reference in state.get("pending_user_creations", {})
            or _local_login_taken(state, grant.login)
            or any(item.get("actor") == grant.actor or item.get("operator", {}).get("approval_sha256") == grant.approval_sha256
                   for item in activations.values())):
        raise PermissionError()


class OperatorFirstActivation:
    """Use a protected operator approval and a pinned recipient factor.

    ``pin_operator(grant)`` holds the external authorization on this exact
    store and grant and yields an independent live check returning True.
    ``pin_factor(challenge, response)`` holds the privately enrolled recipient
    factor through the write and yields a VerifiedActivationFactor. Both are
    trusted server dependencies. The regular sign-in path authenticates the
    completed account. This API never creates a session or an issuer account.
    """

    def __init__(self, accounts, *, pin_operator, pin_factor):
        self._accounts = accounts
        self._store = accounts._rights.store
        self._operator = pin_operator
        self._factor = pin_factor

    @_neutral
    def activate(self, grant, password, factor_response):
        """Commit the exact recipient, factor and terminal receipt together."""
        if type(grant) is not OperatorActivationGrant:
            raise PermissionError()
        with _write_pin(self._operator(grant)) as check:
            if check() is not True:
                raise PermissionError()
            version, snapshot = self._store.load()
            started = self._store.now()
            _unused(snapshot, version, grant, started)
            credential = _credential(_password(password))
            now = self._store.now()
            challenge = ActivationChallenge(grant.issuer, grant.actor, grant.reference, uuid4().hex,
                                            min(_deadline(now, grant.valid_until), now + 60))
            with _write_pin(self._factor(challenge, factor_response)) as proof:
                if (type(proof) is not VerifiedActivationFactor or proof.challenge != challenge
                        or type(proof.sequence) is not int or not 0 <= proof.sequence < 2**63):
                    raise PermissionError()
                factor_id = _opaque(proof.factor_id)
                if factor_id == "0" * 32:
                    raise PermissionError()
                end = min(challenge.expires_at, _deadline(now, proof.expires_at))

                def enroll(generation, state):
                    if check() is not True:
                        raise PermissionError()
                    cutoff = self._store.now()
                    _unused(state, generation, grant, cutoff)
                    accounts = state["local_accounts"]
                    if (not now <= cutoff < end or any(account.get("activation_factor", {}).get("id") == factor_id
                                                       for account in accounts.values())):
                        raise PermissionError()
                    self._accounts._rights._set_grants(generation, state, grant.actor, [])
                    accounts[grant.actor] = {"login": grant.login, "display_name": grant.display_name,
                                             "password": credential, "activation_factor": {
                                                 "id": factor_id, "last_event": proof.sequence}}
                    state.setdefault("first_activations", {})[grant.reference] = _record(grant, factor_id)
                    return {"reference": grant.reference, "status": "activated"}, (now, end)

                return self._accounts._write_user_creation(enroll)

    @_neutral
    def status(self, grant):
        """Resolve a possible receipt loss through the same protected authorization."""
        if type(grant) is not OperatorActivationGrant:
            raise PermissionError()
        confirmed = None
        with self._operator(grant) as check:
            if check() is not True:
                raise PermissionError()
            version, state = self._store.load()
            if version < grant.generation or state["issuer"] != grant.issuer:
                raise PermissionError()
            record = state.get("first_activations", {}).get(grant.reference)
            if record is not None:
                require_active_actor(state, grant.actor)
                account = state["local_accounts"][grant.actor]
                factor = account["activation_factor"]
                now = self._store.now()
                start, end = window(*state.get("validity", {}).get(grant.actor, [None, None]))
                if (record != _record(grant, factor["id"]) or account["login"] != grant.login
                        or account.get("admin_only") or grant.actor not in state["grants"]
                        or (start is not None and now < start) or (end is not None and now >= end)):
                    raise PermissionError()
            if check() is not True:
                raise PermissionError()
            confirmed = "absent" if record is None else "activated"
        if confirmed is None:
            raise PermissionError()
        return {"reference": grant.reference, "status": confirmed}
