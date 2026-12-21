"""Local account operations for a trusted launcher using the live authority."""

import json
import re
import secrets
from threading import Lock
from uuid import uuid4

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .authority import resolve_session
from .service import digest


_LOGIN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
_PASSWORD_WORK = Lock()


def _login(value):
    if type(value) is not str or not _LOGIN.fullmatch(value):
        raise ValueError("Invalid local login name")
    return value.lower()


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
    return actor, account


class LocalAccounts:
    """Use the same live Rights instance as the local catalog and its clients.

    A trusted platform adapter may return (authority instance, stable subject)
    for the current authenticated OS caller. A missing proof disables that path.
    """

    def __init__(self, rights, *, verified_os_identity=None):
        self._rights = rights
        self._verified_os_identity = verified_os_identity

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

    def provision(self, login, display_name, password, *, first=False):
        """Trusted operator setup. Create a stable actor with no document grants."""
        name = _login(login)
        if (type(display_name) is not str or not 1 <= len(display_name) <= 128
                or not display_name.isprintable() or display_name != display_name.strip()):
            raise ValueError("Invalid display name")
        credential = _credential(_password(password))
        actor = uuid4().hex

        def enroll(version, state):
            accounts = state.setdefault("local_accounts", {})
            if (first and accounts) or any(entry["login"] == name for entry in accounts.values()):
                raise ValueError("Local account already exists")
            if actor in accounts or actor in state.get("grants", {}):
                raise RuntimeError("Could not allocate a local account identity")
            self._rights._set_grants(version, state, actor, [])
            accounts[actor] = {"login": name, "display_name": display_name, "password": credential}
            return actor

        return self._commit(enroll)

    @staticmethod
    def _credentials(login, password):
        try:
            return _login(login), _password(password)
        except ValueError:
            raise PermissionError("Local sign-in denied") from None

    def sign_in(self, login, password, *, replace=None):
        """Verify a local password and optionally replace the launcher's active session."""
        name, password = self._credentials(login, password)

        def authenticate(_version, state):
            actor, _ = _authenticated(state, name, password)
            if replace is not None:
                previous, *_ = resolve_session(state, replace, self._rights.store.now())
                if previous not in state["local_accounts"]:
                    raise PermissionError("Local session required")
                self._rights._end_session(state, digest(replace.encode("utf-8")))
            return self._rights._issue_session(state, actor)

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

    def link_os(self, login, password):
        """Link or resume the exact verified OS identity after fresh password verification."""
        name, password = self._credentials(login, password)

        def link(_version, state):
            actor, account = _authenticated(state, name, password)
            anchor = self._os_anchor()
            if (account.get("os_anchor", anchor) != anchor or any(
                    other != actor and entry.get("os_anchor") == anchor
                    for other, entry in state["local_accounts"].items())):
                raise PermissionError("Conflicting operating system identity")
            account.update(os_anchor=anchor, automatic=True)

        self._commit(link)

    def sign_in_from_os(self):
        """Issue a session only for one confirmed and actively linked OS identity."""
        def authenticate(_version, state):
            anchor = self._os_anchor()
            matches = [(actor, account) for actor, account in state.get("local_accounts", {}).items()
                       if account.get("os_anchor") == anchor]
            if len(matches) != 1 or matches[0][1].get("automatic") is not True:
                raise PermissionError("Operating system sign-in unavailable")
            return self._rights._issue_session(state, matches[0][0])

        return self._commit(authenticate)
