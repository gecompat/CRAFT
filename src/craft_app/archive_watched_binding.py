"""Keep and reopen one independently attested watched inspect binding."""

from dataclasses import dataclass
from hashlib import sha256
import json
import re
from uuid import UUID

from .archive import _check_scope, _Denied
from .archive_watched_producer import _private


_LIMIT = 1024


@dataclass(frozen=True)
class WatchedBindingOriginal:
    """Independent approval for the canonical, private binding file."""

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


def _read(path, stamp):
    from craft_archive import transfer

    _private((), (path,))
    with transfer._open(path, "rb") as stream:
        if transfer._descriptor(stream) != stamp:
            raise _Denied("binding")
        raw = stream.read(_LIMIT + 1)
        if transfer._descriptor(stream) != stamp or len(raw) > _LIMIT:
            raise _Denied("binding")
    if transfer._single(path) != stamp:
        raise _Denied("binding")
    return raw


def binding_original(producer, token, scope, approved):
    from craft_archive import transfer

    _check_scope(scope)
    service, assignment = producer._service, producer._assignment
    authority = service._authority
    realm = _realm(authority)
    path = producer._area.directory / "binding.json"
    inserted = None

    try:
        with producer._held() as check_area, service._lock:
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
                expected = {
                    "schema": 1, "purpose": "watched-inspect-binding",
                    "store": realm, "issuer": service._issuer, "owner": producer._owner,
                    "reference": assignment.key, "source": producer._completion_data(source_stamp)["binding"],
                    "source_stamp": list(source_stamp), "label": label,
                }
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

                    inserted = (assignment, label, check_original)
                    service._watched[assignment.key] = inserted
                result = WatchedBindingOriginal(sha256(raw).hexdigest(), original)
        _check_scope(scope)
        return result
    except BaseException:
        if inserted is not None:
            with service._lock:
                if service._watched.get(assignment.key) is inserted:
                    if existing is None:
                        del service._watched[assignment.key]
                    else:
                        service._watched[assignment.key] = existing
        raise
