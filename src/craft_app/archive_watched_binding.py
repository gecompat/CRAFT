"""Keep and reopen one independently attested watched inspect binding."""

from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import json
import os
import re
from uuid import UUID

from .archive import _check_scope, _Denied
from .authority import resolve_session
from .archive_watched_producer import _private


_LIMIT = 1024
_SHA = re.compile(r"[a-f0-9]{64}")
_LABEL = re.compile(r"archive-[a-f0-9]{32}")
_ADD_PURPOSE = "portal-archive-watched-inspect-grant"


@dataclass(frozen=True)
class WatchedBindingOriginal:
    """Independent approval for the canonical, private binding file."""

    digest: str
    stamp: tuple[int, ...]


@dataclass(frozen=True)
class WatchedPreGrantOriginal:
    """Independent approval for the private pre-grant.json original."""

    digest: str
    stamp: tuple[int, ...]


@dataclass(frozen=True)
class WatchedInspectAddOriginal:
    """Independent approval for the private inspect-add.json receipt."""

    digest: str
    stamp: tuple[int, ...]


def _realm(store):
    if (getattr(store, "_runtime", None) != "authority"
            or not isinstance(store._database, str) or not store._database
            or type(store._identity) is not str):
        raise _Denied("authority")
    identity = UUID(store._identity)
    if not identity.int or str(identity) != store._identity:
        raise _Denied("authority")
    return [store._database, store._identity]


def _read(path, stamp, *, links=1):
    from craft_archive import transfer

    _private((), (path,))
    with transfer._open(path, "rb") as stream:
        if transfer._descriptor(stream) != stamp or stamp[-1] != links:
            raise _Denied("binding")
        raw = stream.read(_LIMIT + 1)
        if transfer._descriptor(stream) != stamp or len(raw) > _LIMIT:
            raise _Denied("binding")
    if transfer._entry(path) != stamp:
        raise _Denied("binding")
    return raw


def _record(producer, realm, label, source_stamp):
    service, assignment = producer._service, producer._assignment
    return {
        "schema": 1, "purpose": "watched-inspect-binding",
        "store": realm, "issuer": service._issuer, "owner": producer._owner,
        "reference": assignment.key, "source": producer._completion_data(source_stamp)["binding"],
        "source_stamp": list(source_stamp), "label": label,
    }


def binding_original(producer, token, scope, approved):
    from craft_archive import transfer

    _check_scope(scope)
    service, assignment = producer._service, producer._assignment
    authority = service._authority
    realm = _realm(authority)
    path = producer._area.directory / "binding.json"
    restored = None

    # Acquire producer -> service -> Authority as usual. Keep the service
    # lock through both context exits and publish only after the final check.
    with ExitStack() as locks:
        with producer._held() as check_area:
            locks.enter_context(service._lock)
            existing = service._watched.get(assignment.key)
            with authority.pinned_with_clock() as (_, state, clock):
                original = transfer._entry(path)
                if approved is None:
                    if existing is None or not assignment.matches(existing[0]):
                        raise _Denied("binding")
                    label = existing[1]
                    source_stamp = transfer._single(assignment.source)
                else:
                    if original != approved.stamp or original is None:
                        raise _Denied("binding")
                    raw = _read(path, original)
                    if sha256(raw).hexdigest() != approved.digest:
                        raise _Denied("binding")
                    record = json.loads(raw)
                    label = record["label"]
                    source_stamp = tuple(record["source_stamp"])
                    if existing is not None and (not assignment.matches(existing[0]) or existing[1] != label):
                        raise _Denied("binding")

                if (type(label) is not str or not re.fullmatch(r"archive-[a-f0-9]{32}", label)
                        or len(source_stamp) != 6 or any(type(value) is not int for value in source_stamp)):
                    raise _Denied("binding")
                expected = _record(producer, realm, label, source_stamp)
                encoded = json.dumps(expected).encode("ascii")
                if len(encoded) > _LIMIT:
                    raise _Denied("binding")

                def check():
                    _check_scope(scope)
                    check_area()
                    if (service._watched.get(assignment.key) is not existing
                            or transfer._single(assignment.source) != source_stamp):
                        raise _Denied("binding")
                    actor, allowed, _ = service._resolve(state, token, clock())
                    if (actor != producer._owner or label not in allowed
                            or label not in state["grants"][actor]):
                        raise _Denied("access")
                    _check_scope(scope)
                    return True

                if transfer.inspect_source(assignment.source, authorize=check, integrity=check) != (
                        assignment.revision, source_stamp):
                    raise _Denied("source_revision")
                if approved is None and original is None:
                    def check_new():
                        check()
                        if transfer._entry(path) is not None:
                            raise _Denied("binding")

                    transfer._replace_record(path, expected, producer._area.identity, check_new)
                    original = transfer._single(path)

                raw = _read(path, original)
                if raw != encoded:
                    raise _Denied("binding")
                check()
                if approved is not None:
                    def check_original(actor):
                        if actor != producer._owner:
                            raise _Denied("access")
                        parent, _, area_id = transfer._locations(assignment.source, assignment.source,
                                                                 producer._area.directory)
                        lock = producer._area.directory / "completion.lock"
                        if (parent != producer._source_parent or area_id != producer._area.identity
                                or transfer._single(lock) != producer._area.lock_stamp
                                or transfer._single(assignment.source) != source_stamp
                                or _read(path, approved.stamp) != encoded):
                            raise _Denied("binding")

                    restored = (assignment, label, check_original)
                result = WatchedBindingOriginal(sha256(raw).hexdigest(), original)
        _check_scope(scope)
        if restored is not None:
            service._watched[assignment.key] = restored
        return result


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii") + b"\n"


def _approved(path, approval):
    if (type(approval.digest) is not str or not _SHA.fullmatch(approval.digest)
            or type(approval.stamp) is not tuple or len(approval.stamp) != 6
            or any(type(member) is not int for member in approval.stamp)):
        raise _Denied("binding")
    raw = _read(path, approval.stamp)
    if sha256(raw).hexdigest() != approval.digest:
        raise _Denied("binding")
    record = json.loads(raw)
    if type(record) is not dict or _canonical(record) != raw:
        raise _Denied("binding")
    return record


def _publish_prepared(path, encoded, check):
    """Publish with no replacement and recover an exact interrupted link."""
    from craft_archive import transfer

    pending = path.with_name("binding.first-seal.pending")
    current, staged = transfer._entry(path), transfer._entry(pending)
    if current is not None and staged is None:
        if _read(path, current) != encoded:
            raise _Denied("binding")
        check()
        transfer._sync(path.parent)
        return current
    if current is None and staged is None:
        check()
        with transfer._open(pending, "xb") as stream:
            if stream.write(encoded) != len(encoded):
                raise _Denied("binding")
        staged = transfer._single(pending)
    if _read(pending, staged, links=2 if current is not None else 1) != encoded:
        raise _Denied("binding")
    if current is None:
        with transfer._open(pending, "r+b") as stream:
            if transfer._descriptor(stream) != staged:
                raise _Denied("binding")
            os.fsync(stream.fileno())
        if transfer._single(pending) != staged:
            raise _Denied("binding")
        check()
        os.link(pending, path)
        current = transfer._entry(path)
    check()
    if (current != transfer._entry(path) or current != transfer._entry(pending)
            or current[-1] != 2 or current[:2] != staged[:2]):
        raise _Denied("binding")
    pending.unlink()
    transfer._sync(path.parent)
    sealed = transfer._single(path)
    if sealed[:2] != current[:2]:
        raise _Denied("binding")
    return sealed


def seal_prepared(producer, token, scope, prepared, added):
    """Create the first seal from independent attestations without opening it."""
    from craft_archive import transfer

    _check_scope(scope)
    if type(prepared) is not WatchedPreGrantOriginal or type(added) is not WatchedInspectAddOriginal:
        raise _Denied("binding")
    service, assignment, area = producer._service, producer._assignment, producer._area
    authority = service._authority
    pre_path, add_path = area.directory / "pre-grant.json", area.directory / "inspect-add.json"
    path = area.directory / "binding.json"
    with producer._held() as check_area, service._lock, authority.pinned_with_clock() as (generation, state, clock):
        if assignment.key in service._watched:
            raise _Denied("binding")
        pre, receipt = _approved(pre_path, prepared), _approved(add_path, added)
        if pre.keys() != {"schema", "purpose", "seal", "area", "lock", "grant", "issued_at", "valid_until"}:
            raise _Denied("binding")
        start, end = pre["issued_at"], pre["valid_until"]
        if (type(pre["schema"]) is not int or pre["schema"] != 1
                or pre["purpose"] != "watched-inspect-pre-grant"
                or _canonical(pre["area"]) != _canonical(area.identity)
                or _canonical(pre["lock"]) != _canonical(area.lock_stamp)
                or type(pre["seal"]) is not dict or type(pre["grant"]) is not str
                or not _SHA.fullmatch(pre["grant"]) or pre["grant"] == "0" * 64
                or type(start) is not int or type(end) is not int or not 0 < start < end < 2**53):
            raise _Denied("binding")
        label = pre["seal"].get("label")
        if type(label) is not str or not _LABEL.fullmatch(label) or label == "archive-" + "0" * 32:
            raise _Denied("binding")
        realm, source_stamp = _realm(authority), transfer._single(assignment.source)
        expected = _record(producer, realm, label, source_stamp)
        if _canonical(pre["seal"]) != _canonical(expected):
            raise _Denied("binding")
        owner = [service._issuer, producer._owner]
        operation = sha256(_canonical([_ADD_PURPOSE, realm[1], owner, label, "add"])).hexdigest()[:32]
        if (receipt.keys() != {"schema", "purpose", "run", "action", "binding", "added", "approval", "result", "generation"}
                or type(receipt["schema"]) is not int or receipt["schema"] != 1
                or (receipt["purpose"], receipt["run"], receipt["action"], receipt["binding"], receipt["added"],
                    receipt["result"]) != (_ADD_PURPOSE, operation, "add", pre["grant"], None, "added")
                or type(receipt["approval"]) is not str or not _SHA.fullmatch(receipt["approval"])
                or receipt["approval"] == "0" * 64
                or type(receipt["generation"]) is not int or not 1 < receipt["generation"] <= generation):
            raise _Denied("binding")

        def verify_files():
            check_area()
            if (transfer._single(assignment.source) != source_stamp or transfer._single(pre_path) != prepared.stamp
                    or transfer._single(add_path) != added.stamp or assignment.key in service._watched):
                raise _Denied("binding")

        def check():
            _check_scope(scope)
            verify_files()
            actor, effective, _ = service._resolve(state, token, clock())
            if actor != producer._owner or label not in effective or label not in state["grants"][actor]:
                raise _Denied("access")
            verify_files()
            now = clock()
            current, allowed, *_ = resolve_session(state, token, now)
            if not start <= now < end or current != actor or label not in allowed:
                raise _Denied("access")
            _check_scope(scope)
            return True

        if transfer.inspect_source(assignment.source, authorize=check, integrity=check) != (
                assignment.revision, source_stamp):
            raise _Denied("source_revision")
        encoded = json.dumps(expected).encode("ascii")
        if len(encoded) > _LIMIT:
            raise _Denied("binding")
        sealed = _publish_prepared(path, encoded, check)
        if _read(path, sealed) != encoded:
            raise _Denied("binding")
        check()
        result = WatchedBindingOriginal(sha256(encoded).hexdigest(), sealed)
    _check_scope(scope)
    return result
