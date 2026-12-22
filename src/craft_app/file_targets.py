"""Resolve approved file routes and prepare immutable versions for publication."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO


class FileTargetError(RuntimeError):
    """The route or exact version could not be established."""


@dataclass(frozen=True)
class FileTarget:
    id: str
    root: Path
    kind: str = "local"
    # Set only after the configured destination has been assessed.
    qualified: bool = False


@dataclass(frozen=True)
class SizeRoute:
    minimum: int
    maximum: int | None
    target: str


@dataclass(frozen=True)
class Rule:
    id: str
    target: str
    module: str | None = None
    source: str | None = None
    data_kind: str | None = None
    sizes: tuple[SizeRoute, ...] = ()


@dataclass(frozen=True)
class FileRequest:
    module: str
    source: str
    data_kind: str
    size: int | None
    # Supplied by the coordinator after checking purpose, source and protection scope.
    allowed_targets: frozenset[str]


@dataclass(frozen=True)
class Selection:
    revision: str
    rule: str
    size_route: SizeRoute | None
    request: FileRequest
    target: FileTarget


def _identifier(value: str) -> bool:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= 128


def _size(value: int | None) -> bool:
    return type(value) is int and value >= 0


def _allows(request: FileRequest, target: str) -> bool:
    return (
        isinstance(request.allowed_targets, frozenset)
        and all(_identifier(value) for value in request.allowed_targets)
        and target in request.allowed_targets
    )


class FileRoutes:
    def __init__(
        self, revision: str, targets: tuple[FileTarget, ...],
        default: Rule, overrides: tuple[Rule, ...] = (),
    ):
        self._revision = revision
        self._targets = {target.id: target for target in targets}
        self._rules = (default, *overrides)
        self._selectors = {
            rule.id: {
                key: value
                for key in ("module", "source", "data_kind")
                if (value := getattr(rule, key)) is not None
            }
            for rule in self._rules
        }
        if (
            not _identifier(revision) or len(self._targets) != len(targets)
            or len(self._selectors) != len(self._rules) or self._selectors[default.id]
            or any(not self._selectors[rule.id] for rule in overrides)
        ):
            raise FileTargetError("Invalid routing configuration")
        for target in targets:
            if (
                not _identifier(target.id) or target.kind not in ("local", "share")
                or not isinstance(target.root, Path) or not target.root.is_absolute()
                or ".." in target.root.parts
            ):
                raise FileTargetError("Invalid file target")
        for rule in self._rules:
            if (
                not _identifier(rule.id) or rule.target not in self._targets
                or any(not _identifier(value) for value in self._selectors[rule.id].values())
            ):
                raise FileTargetError("Invalid route rule")
            for bucket in rule.sizes:
                if (
                    bucket.target not in self._targets or not _size(bucket.minimum)
                    or (bucket.maximum is not None and (
                        not _size(bucket.maximum) or bucket.maximum <= bucket.minimum
                    ))
                ):
                    raise FileTargetError("Invalid size route")
            buckets = sorted(rule.sizes, key=lambda bucket: bucket.minimum)
            for before, after in zip(buckets, buckets[1:]):
                if before.maximum is None or before.maximum > after.minimum:
                    raise FileTargetError("Overlapping size routes")

    def target(self, target_id: str) -> FileTarget:
        target = self._targets.get(target_id)
        if target is None or target.qualified is not True:
            raise FileTargetError("The selected target is unavailable or unapproved")
        return target

    def select(self, request: FileRequest) -> Selection:
        if not _size(request.size):
            raise FileTargetError("The exact size is required before routing")
        if not all(_identifier(value) for value in (request.module, request.source, request.data_kind)):
            raise FileTargetError("Invalid file request")
        matching = [
            (rule, self._selectors[rule.id].items()) for rule in self._rules
            if all(getattr(request, key) == value for key, value in self._selectors[rule.id].items())
        ]
        effective = [
            rule for rule, selectors in matching
            if not any(selectors < other for _, other in matching)
        ]
        if len(effective) != 1:
            raise FileTargetError("Conflicting route rules")
        rule = effective[0]
        bucket = next((
            bucket for bucket in rule.sizes
            if bucket.minimum <= request.size
            and (bucket.maximum is None or request.size < bucket.maximum)
        ), None)
        target = self.target(bucket.target if bucket else rule.target)
        if not _allows(request, target.id):
            raise FileTargetError("The selected target is unavailable or unapproved")
        return Selection(self._revision, rule.id, bucket, request, target)


@dataclass(frozen=True)
class FileVersion:
    order: str
    object_id: str
    version: str
    sha256: str
    binding: str = ""


@dataclass(frozen=True)
class VerifiedVersion:
    file: FileVersion
    target: str
    size: int
    revision: str
    rule: str

    def _header(self) -> bytes:
        fields = (
            self.file.order, self.file.object_id, self.file.version, self.file.sha256,
            self.target, self.size, self.revision, self.rule,
        )
        if self.file.binding:
            fields += (self.file.binding,)
        return json.dumps(fields, ensure_ascii=True).encode("ascii") + b"\n"

    def _filename(self) -> str:
        key = json.dumps((self.file.object_id, self.file.version)).encode("ascii")
        return hashlib.sha256(key).hexdigest() + ".version"


def _redirected(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _identity(info: os.stat_result) -> tuple[int, int]:
    if not info.st_ino:
        raise FileTargetError("The file target does not provide stable identities")
    return info.st_dev, info.st_ino


class FileStore:
    """A portable adapter for an exclusively managed, qualified output root."""

    def __init__(self, target: FileTarget):
        if (
            target.qualified is not True or target.kind not in ("local", "share")
            or not target.root.is_absolute() or ".." in target.root.parts
        ):
            raise FileTargetError("The file target is unavailable or unapproved")
        self.target = target
        try:
            self._root_identity = self._inspect_root()
        except OSError as exc:
            raise FileTargetError("The file target is unavailable") from exc

    def _inspect_root(self) -> tuple[int, int]:
        root = self.target.root
        for path in (*reversed(root.parents), root):
            info = path.lstat()
            if _redirected(info) or not stat.S_ISDIR(info.st_mode):
                raise FileTargetError("The file target contains a directory redirection")
        return _identity(info)

    def _check_root(self) -> None:
        if self._inspect_root() != self._root_identity:
            raise FileTargetError("The file target identity changed")

    def _sync_root(self) -> None:
        if os.name == "posix":
            fd = os.open(self.target.root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                if _identity(os.fstat(fd)) != self._root_identity:
                    raise FileTargetError("The file target identity changed")
                os.fsync(fd)
            finally:
                os.close(fd)

    def prepare(
        self, selection: Selection, version: FileVersion, source: BinaryIO,
    ) -> VerifiedVersion:
        """Copy and verify a reserved version. The caller owns active publication."""
        size = selection.request.size
        if (
            selection.target != self.target or not _allows(selection.request, self.target.id)
            or not _size(size) or not all(_identifier(value) for value in (
                version.order, version.object_id, version.version, selection.rule, selection.revision,
            )) or not isinstance(version.sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", version.sha256)
            or not isinstance(version.binding, str)
            or (version.binding and not re.fullmatch(r"[a-f0-9]{64}", version.binding))
        ):
            raise FileTargetError("Invalid version request")
        receipt = VerifiedVersion(
            version, self.target.id, size, selection.revision, selection.rule,
        )
        try:
            self._check_root()
            final = self.target.root / receipt._filename()
            # A retry checks the existing version and still validates its supplied payload.
            if final.exists() or final.is_symlink():
                self._transfer(source, receipt)
                self._read_version(final, receipt)
                self._sync_root()
                return receipt
            fd, name = tempfile.mkstemp(prefix=".stage-", dir=self.target.root)
            stage = Path(name)
            try:
                stage_id = _identity(os.fstat(fd))
            finally:
                os.close(fd)
            try:
                self._check_root()
                # Close the creator handle before linking or removing its alias.
                probe = stage.with_suffix(".probe")
                try:
                    self._link(stage, probe, stage_id)
                    self._sync_root()
                finally:
                    self._unlink_owned(probe, stage_id, missing_ok=True)
                with stage.open("r+b") as stream:
                    if _identity(os.fstat(stream.fileno())) != stage_id:
                        raise FileTargetError("The staging file identity changed")
                    stream.write(receipt._header())
                    self._transfer(source, receipt, stream)
                    stream.flush()
                    os.fsync(stream.fileno())
                self._check_root()
                self._read_version(stage, receipt)
                try:
                    self._link(stage, final, stage_id)
                except FileExistsError:
                    # An equivalent concurrent attempt is a successful replay.
                    pass
                self._read_version(final, receipt)
                self._sync_root()
            finally:
                self._unlink_owned(stage, stage_id)
        except OSError as exc:
            raise FileTargetError("The file version could not be confirmed") from exc
        return receipt

    def reconcile(self, receipt: VerifiedVersion, source: BinaryIO | None = None) -> bool:
        """Verify and flush the expected version, or establish that no entry exists."""
        if receipt.target != self.target.id:
            raise FileTargetError("The read is bound to another file target")
        try:
            self._check_root()
            path = self.target.root / receipt._filename()
            try:
                path.lstat()
            except FileNotFoundError:
                self._check_root()
                return False
            self._read_version(path, receipt)
            if source is not None:
                self._transfer(source, receipt)
            self._sync_root()
        except OSError as exc:
            raise FileTargetError("The file version could not be confirmed") from exc
        return True

    def read(self, receipt: VerifiedVersion) -> bytes:
        """Read a coordinator-confirmed version after verifying its entire payload."""
        if receipt.target != self.target.id:
            raise FileTargetError("The read is bound to another file target")
        try:
            return self._read_version(
                self.target.root / receipt._filename(), receipt, collect=True,
            )
        except OSError as exc:
            raise FileTargetError("The file version could not be confirmed") from exc

    def _link(self, stage: Path, destination: Path, stage_id: tuple[int, int]) -> None:
        self._check_root()
        info = stage.lstat()
        if _redirected(info) or not stat.S_ISREG(info.st_mode) or _identity(info) != stage_id:
            raise FileTargetError("The staging file identity changed")
        os.link(stage, destination)

    def _unlink_owned(
        self, path: Path, expected: tuple[int, int], *, missing_ok: bool = False,
    ) -> None:
        self._check_root()
        try:
            info = path.lstat()
        except FileNotFoundError:
            if missing_ok:
                return
            raise
        if _redirected(info) or _identity(info) != expected:
            raise FileTargetError("The staging file identity changed")
        path.unlink()

    def _read_version(self, path: Path, receipt: VerifiedVersion, *, collect: bool = False) -> bytes:
        self._check_root()
        before = path.lstat()
        if _redirected(before) or not stat.S_ISREG(before.st_mode):
            raise FileTargetError("The version is not a regular file")
        with path.open("rb") as stream:
            if _identity(os.fstat(stream.fileno())) != _identity(before):
                raise FileTargetError("The version identity changed")
            header = receipt._header()
            if stream.read(len(header)) != header:
                raise FileTargetError("The version belongs to a different request")
            result = self._transfer(stream, receipt, collect=collect)
        self._check_root()
        after = path.lstat()
        if _redirected(after) or _identity(after) != _identity(before):
            raise FileTargetError("The version identity changed")
        return result

    @staticmethod
    def _transfer(
        source: BinaryIO, receipt: VerifiedVersion, destination: BinaryIO | None = None,
        *, collect: bool = False,
    ) -> bytes:
        digest = hashlib.sha256()
        payload = bytearray() if collect else None
        remaining = receipt.size
        while remaining:
            chunk = source.read(min(remaining, 1024 * 1024))
            if not isinstance(chunk, bytes) or not chunk or len(chunk) > remaining:
                raise FileTargetError("The version length differs from the request")
            remaining -= len(chunk)
            digest.update(chunk)
            if destination is not None:
                destination.write(chunk)
            if payload is not None:
                payload.extend(chunk)
        if source.read(1) != b"" or digest.hexdigest() != receipt.file.sha256:
            raise FileTargetError("The version integrity differs from the request")
        return bytes(payload) if payload is not None else b""
