"""Reserve and publish verified file references through the metadata Store."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from typing import BinaryIO, Callable

from .file_targets import (
    FileRequest, FileRoutes, FileStore, FileTargetError, FileVersion, Selection,
    VerifiedVersion,
)
from .store import Store


_KEY = "file_publications"
_ATTEMPTS = 5


class PublicationConflict(FileTargetError):
    """The reservation no longer matches an admissible publication."""


@dataclass(frozen=True)
class FileOrder:
    order: str
    object_id: str
    version: str
    predecessor: str | None
    module: str
    source: str
    source_revision: str
    data_kind: str
    purpose: str
    protection_scope: str
    size: int
    sha256: str

    def _validate(self) -> None:
        for value in (
            self.order, self.object_id, self.version, self.module, self.source,
            self.source_revision, self.data_kind, self.purpose, self.protection_scope,
        ):
            if not _id(value):
                raise ValueError("Invalid file order identifier")
        if self.predecessor is not None and (not _id(self.predecessor) or self.predecessor == self.order):
            raise ValueError("Invalid predecessor")
        if type(self.size) is not int or not 0 <= self.size < 2**63 or not _is_digest(self.sha256):
            raise ValueError("Invalid size or digest")

    def _request(self, allowed: frozenset[str]) -> FileRequest:
        return FileRequest(self.module, self.source, self.data_kind, self.size, allowed)


def _id(value: str) -> bool:
    return type(value) is str and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", value))


def _is_digest(value: str) -> bool:
    return type(value) is str and bool(re.fullmatch(r"[a-f0-9]{64}", value))


def _digest(record: dict) -> str:
    payload = json.dumps(record, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def _commit(store: Store, generation: int, state: dict) -> int | None:
    try:
        return store.commit(generation, state)
    except RuntimeError as exc:
        # Store reports a known compare-and-swap loss using this exact error.
        if exc.args != ("Stale generation",):
            raise
        return None


def _registry(state: dict) -> dict:
    return state.get(_KEY, {"orders": {}, "active": {}})


@dataclass(frozen=True)
class _Reservation:
    order: FileOrder
    target: str
    revision: str
    rule: str

    @classmethod
    def load(cls, row: dict) -> _Reservation:
        reservation = cls(FileOrder(**row["order"]), row["target"], row["revision"], row["rule"])
        reservation.order._validate()
        if (
            row.keys() != {"order", "target", "revision", "rule", "published"}
            or not all(_id(value) for value in (reservation.target, reservation.revision, reservation.rule))
            or type(row["published"]) is not bool
        ):
            raise ValueError("Invalid file reservation")
        return reservation

    def receipt(self) -> VerifiedVersion:
        order = self.order
        binding = _digest(asdict(order))
        file = FileVersion(order.order, order.object_id, order.version, order.sha256, binding)
        return VerifiedVersion(file, self.target, order.size, self.revision, self.rule)


# The trusted request boundary binds an authenticated actor outside this module.
# The policy inspects the exact source revision and returns the permitted target IDs.
TargetPolicy = Callable[[dict, str, FileOrder], frozenset[str]]


class FilePublications:
    def __init__(self, store: Store, routes: FileRoutes, allowed_targets: TargetPolicy):
        self.store = store
        self.routes = routes
        self._policy = allowed_targets

    def _allowed(self, state: dict, action: str, order: FileOrder) -> frozenset[str]:
        allowed = self._policy(state, action, order)
        if not isinstance(allowed, frozenset) or not allowed or not all(_id(item) for item in allowed):
            raise PermissionError("File action unavailable")
        return allowed

    def _check(self, state: dict, action: str, reservation: _Reservation) -> frozenset[str]:
        allowed = self._allowed(state, action, reservation.order)
        if reservation.target not in allowed:
            raise PermissionError("File action unavailable")
        return allowed

    def reserve(self, order: FileOrder) -> VerifiedVersion:
        """Durably bind an operation to one target and one expected active order."""
        order._validate()
        for _ in range(_ATTEMPTS):
            generation, state = self.store.load()
            allowed = self._allowed(state, "publish", order)
            files = _registry(state)
            row = files["orders"].get(order.order)
            if row is not None:
                reservation = _Reservation.load(row)
                if reservation.order != order or reservation.target not in allowed:
                    raise PublicationConflict("Reservation mismatch")
                _check_predecessor(files, reservation, row["published"])
                return reservation.receipt()
            if files["active"].get(order.object_id) != order.predecessor:
                raise PublicationConflict("Stale predecessor")
            if order.predecessor is not None:
                previous = _Reservation.load(files["orders"][order.predecessor]).order
                if _provenance(order) != _provenance(previous):
                    raise PublicationConflict("Publication provenance changed")
            if any(
                (entry["order"]["object_id"], entry["order"]["version"]) == (order.object_id, order.version)
                for entry in files["orders"].values()
            ):
                raise PublicationConflict("Version already reserved")
            selection = self.routes.select(order._request(allowed))
            reservation = _Reservation(order, selection.target.id, selection.revision, selection.rule)
            row = asdict(reservation)
            row["published"] = False
            _Reservation.load(row)
            files["orders"][order.order] = row
            state[_KEY] = files
            if _commit(self.store, generation, state) is not None:
                return reservation.receipt()
        raise PublicationConflict("Concurrent reservation")

    def publish(self, order: FileOrder, source: BinaryIO | None = None) -> VerifiedVersion:
        """Verify the reserved version and atomically change its active reference."""
        order._validate()
        _, state = self.store.load()
        allowed = self._allowed(state, "publish", order)
        files, row, reservation = self._pending(state, order)
        if reservation.target not in allowed:
            raise PermissionError("File action unavailable")
        _check_predecessor(files, reservation, row["published"])
        receipt = reservation.receipt()
        storage = FileStore(self.routes.target(reservation.target))
        if not storage.reconcile(receipt, source):
            if row["published"] or source is None:
                raise FileTargetError("The reserved file version is unavailable")
            selection = Selection(reservation.revision, reservation.rule, None,
                                  order._request(allowed), storage.target)
            if storage.prepare(selection, receipt.file, source) != receipt:
                raise FileTargetError("The file verification did not match the reservation")
        for _ in range(_ATTEMPTS):
            generation, state = self.store.load()
            files, row, current = self._pending(state, order)
            self._check(state, "publish", current)
            if current != reservation:
                raise PublicationConflict("Reservation changed")
            _check_predecessor(files, reservation, row["published"])
            if row["published"]:
                return receipt
            row["published"] = True
            files["active"][order.object_id] = order.order
            if _commit(self.store, generation, state) is not None:
                return receipt
        raise PublicationConflict("Concurrent publication")

    @staticmethod
    def _pending(state: dict, order: FileOrder) -> tuple[dict, dict, _Reservation]:
        files = _registry(state)
        row = files["orders"].get(order.order)
        if row is None:
            raise PublicationConflict("A durable reservation is required")
        reservation = _Reservation.load(row)
        if reservation.order != order:
            raise PublicationConflict("Reservation mismatch")
        return files, row, reservation

    def read_active(self, object_id: str, *, rebuild: bool = False) -> bytes:
        """Read only the active authorized source revision pinned at request start."""
        if not _id(object_id) or type(rebuild) is not bool:
            raise ValueError("Invalid object request")
        _, state = self.store.load()
        files = _registry(state)
        key = files["active"].get(object_id)
        row = files["orders"].get(key)
        if row is None:
            raise PermissionError("File action unavailable")
        reservation = _Reservation.load(row)
        if not row["published"] or reservation.order.object_id != object_id or reservation.order.order != key:
            raise FileTargetError("The active version is inconsistent")
        self._check(state, "rebuild" if rebuild else "read", reservation)
        return FileStore(self.routes.target(reservation.target)).read(reservation.receipt())

    def recovery_manifest(self) -> tuple[dict, str]:
        """Capture a registry and digest for trusted backup tooling."""
        _, state = self.store.load()
        manifest = _registry(state)
        _validate_manifest(manifest)
        return manifest, _digest(manifest)

    def recover(self, manifest: dict, *, expected_digest: str) -> int:
        """Restore a confirmed registry into an empty namespace after file verification."""
        if not _is_digest(expected_digest) or _digest(manifest) != expected_digest:
            raise PermissionError("Unconfirmed recovery manifest")
        # Freeze the authenticated input independently of caller-owned dictionaries.
        manifest = json.loads(json.dumps(manifest))
        if _digest(manifest) != expected_digest:
            raise PermissionError("Unconfirmed recovery manifest")
        reservations = _validate_manifest(manifest)
        for _ in range(_ATTEMPTS):
            generation, state = self.store.load()
            if _KEY in state and state[_KEY] != manifest:
                raise PublicationConflict("Recovery requires an empty registry")
            for reservation in reservations:
                self._check(state, "recover", reservation)
                if not FileStore(self.routes.target(reservation.target)).reconcile(reservation.receipt()):
                    raise FileTargetError("A recovered version is unavailable")
            if _KEY in state:
                return generation
            state[_KEY] = manifest
            committed = _commit(self.store, generation, state)
            if committed is not None:
                return committed
        raise PublicationConflict("Concurrent recovery")


def _provenance(order: FileOrder) -> tuple[str, str, str, str]:
    return order.module, order.source, order.purpose, order.protection_scope


def _check_predecessor(files: dict, reservation: _Reservation, published: bool) -> None:
    order = reservation.order
    expected = order.order if published else order.predecessor
    if files["active"].get(order.object_id) != expected:
        raise PublicationConflict("Stale predecessor")


def _validate_manifest(files: dict) -> list[_Reservation]:
    if (
        type(files) is not dict or files.keys() != {"orders", "active"}
        or not all(type(value) is dict for value in files.values())
    ):
        raise ValueError("Invalid recovery manifest")
    orders = {key: _Reservation.load(row) for key, row in files["orders"].items()}
    versions = {(item.order.object_id, item.order.version) for item in orders.values()}
    if len(versions) != len(orders) or any(item.order.order != key for key, item in orders.items()):
        raise ValueError("Conflicting recovery reservations")
    published = {key: item for key, item in orders.items() if files["orders"][key]["published"]}
    visited = set()
    for object_id, head in files["active"].items():
        if not _id(object_id) or not _id(head):
            raise ValueError("Invalid active recovery reference")
        while head is not None:
            item = published.get(head)
            if item is None or item.order.object_id != object_id or head in visited:
                raise ValueError("Invalid recovered version chain")
            visited.add(head)
            head = item.order.predecessor
    if visited != published.keys():
        raise ValueError("Unreferenced published version")
    for key, item in orders.items():
        previous = item.order.predecessor
        if previous is not None and (
            previous not in published or published[previous].order.object_id != item.order.object_id
            or _provenance(published[previous].order) != _provenance(item.order)
        ):
            raise ValueError("Invalid recovered predecessor")
    return list(published.values())
