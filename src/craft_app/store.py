"""Optimistic metadata storage and authenticated, portable metadata snapshots.

Callers provide JSON metadata only. Exclude source paths, document contents and
credentials when constructing the state. The snapshot key is supplied separately.
"""

import json
import os
import stat
from contextlib import contextmanager
from pathlib import Path
from threading import Lock
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


_MAX_BYTES = 20 * 1024 * 1024
_PART_BYTES = 1024 * 1024
_TAG_BYTES = 16
_MANIFEST = "manifest.json"
_MANIFEST_LIMIT = 4096


def _encode(state: dict) -> bytes:
    if not isinstance(state, dict):
        raise TypeError("Expected a metadata object")
    data = json.dumps(state, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")
    if len(data) > _MAX_BYTES:
        raise ValueError("Metadata exceeds the size limit")
    return data


def _decode(data: bytes) -> dict:
    if len(data) > _MAX_BYTES:
        raise ValueError("Metadata exceeds the size limit")
    state = json.loads(data.decode("utf-8"))
    if not isinstance(state, dict) or _encode(state) != data:
        raise ValueError("Invalid metadata format")
    return state


class Store:
    """One generation per complete state, in memory or a dedicated SQL Server DB.

    A connection factory must create fresh pymssql connections to the intended
    database. Initialization creates only the metadata table and its initial row.
    """

    def __init__(self, connect: Callable | None = None):
        self._connect = connect
        if connect is None:
            self._lock = Lock()
            self._row = (0, b"{}")
        else:
            with self._transaction() as cursor:
                cursor.execute("""
                    DECLARE @result int;
                    EXEC @result = sys.sp_getapplock
                        @Resource = N'craft_metadata_init',
                        @LockMode = 'Exclusive', @LockOwner = 'Transaction',
                        @LockTimeout = 10000;
                    IF @result < 0 THROW 51000, 'Metadata lock failed', 1;
                    IF OBJECT_ID(N'dbo.craft_metadata', N'U') IS NULL
                    BEGIN
                        CREATE TABLE dbo.craft_metadata (
                            singleton tinyint PRIMARY KEY CHECK (singleton = 1),
                            generation bigint NOT NULL CHECK (generation >= 0),
                            payload nvarchar(max) NOT NULL
                        );
                        INSERT INTO dbo.craft_metadata (singleton, generation, payload)
                        VALUES (1, 0, N'{}');
                    END;
                """)

    @contextmanager
    def _transaction(self):
        connection = self._connect()
        try:
            connection.autocommit(False)
            with connection.cursor() as cursor:
                yield cursor
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def load(self) -> tuple[int, dict]:
        if self._connect is None:
            with self._lock:
                version, data = self._row
        else:
            with self._transaction() as cursor:
                cursor.execute("""
                    SELECT generation, payload FROM dbo.craft_metadata
                    WHERE singleton = 1
                """)
                row = cursor.fetchone()
                if row is None:
                    raise RuntimeError("Missing metadata row")
                version, payload = row
                data = payload.encode("utf-8")
        return version, _decode(data)

    @contextmanager
    def pinned(self):
        """Hold this row stable while a separate recovery store is published."""
        if self._connect is None:
            with self._lock:
                version, data = self._row
                yield version, _decode(data)
            return
        with self._transaction() as cursor:
            cursor.execute("""
                SELECT generation, payload FROM dbo.craft_metadata WITH (HOLDLOCK)
                WHERE singleton = 1
            """)
            row = cursor.fetchone()
            if row is None:
                raise RuntimeError("Missing metadata row")
            yield row[0], _decode(row[1].encode("utf-8"))

    def commit(self, version: int, state: dict) -> int:
        if type(version) is not int or not 0 <= version < 2**63 - 1:
            raise ValueError("Invalid generation")
        data = _encode(state)
        if self._connect is None:
            with self._lock:
                if self._row[0] != version:
                    raise RuntimeError("Stale generation")
                self._row = (version + 1, data)
                return version + 1
        with self._transaction() as cursor:
            cursor.execute("""
                UPDATE dbo.craft_metadata
                SET generation = generation + 1, payload = %s
                OUTPUT INSERTED.generation
                WHERE singleton = 1 AND generation = %s
            """, (data.decode("utf-8"), version))
            row = cursor.fetchone()
            if row is None:
                raise RuntimeError("Stale generation")
            return row[0]


def _manifest(size: int, nonce: bytes) -> dict:
    if type(size) is not int or not 2 <= size <= _MAX_BYTES or len(nonce) != 12:
        raise ValueError("Invalid snapshot size or nonce")
    count = (size + _TAG_BYTES + _PART_BYTES - 1) // _PART_BYTES
    return {"format": 1, "nonce": nonce.hex(), "size": size,
            "parts": [f"part-{index:04d}.bin" for index in range(1, count + 1)]}


def _is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _check_directory(directory: Path) -> None:
    info = directory.lstat()
    if _is_link(info) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("Expected a regular snapshot directory")


def _regular(path: Path) -> os.stat_result:
    info = path.lstat()
    if _is_link(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("Expected an unlinked regular file")
    return info


def _read(path: Path, info: os.stat_result) -> bytes:
    def opener(name, flags):
        return os.open(name, flags | getattr(os, "O_NOFOLLOW", 0))

    with open(path, "rb", opener=opener) as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("Snapshot changed while opening")
        data = stream.read(info.st_size + 1)
    if len(data) != info.st_size:
        raise ValueError("Snapshot changed while reading")
    return data


def dump_snapshot(directory: Path, state: dict, key: bytes) -> None:
    """Write to a new or empty directory. Publish the manifest last."""
    data = _encode(state)
    nonce = os.urandom(12)
    manifest = _manifest(len(data), nonce)
    header = _encode(manifest)
    ciphertext = AESGCM(key).encrypt(nonce, data, header)
    directory.mkdir(parents=True, exist_ok=True)
    _check_directory(directory)
    if any(directory.iterdir()):
        raise FileExistsError("Snapshot directory must be empty")
    written = []

    def write(name, content):
        path = directory / name
        with path.open("xb") as stream:
            written.append((path, os.fstat(stream.fileno())))
            stream.write(content)

    try:
        for index, name in enumerate(manifest["parts"]):
            start = index * _PART_BYTES
            write(name, ciphertext[start:start + _PART_BYTES])
        write(_MANIFEST, header)
    except BaseException:
        for path, info in reversed(written):
            if path.exists() and os.path.samestat(path.lstat(), info):
                path.unlink()
        raise


def read_snapshot(directory: Path, key: bytes) -> dict:
    """Validate all names and sizes, then authenticate before decoding any state."""
    _check_directory(directory)
    path = directory / _MANIFEST
    info = _regular(path)
    if not 0 < info.st_size <= _MANIFEST_LIMIT:
        raise ValueError("Invalid manifest size")
    header = _read(path, info)
    try:
        fields = json.loads(header.decode("utf-8"))
        nonce = bytes.fromhex(fields["nonce"])
        manifest = _manifest(fields["size"], nonce)
    except (ValueError, KeyError, TypeError) as error:
        raise ValueError("Invalid snapshot manifest") from error

    # Derive every path locally. Never open a filename supplied by the manifest.
    if _encode(manifest) != header:
        raise ValueError("Unexpected snapshot manifest")
    names = manifest["parts"]
    if {entry.name for entry in directory.iterdir()} != {_MANIFEST, *names}:
        raise ValueError("Incomplete or unexpected snapshot parts")
    remaining = manifest["size"] + _TAG_BYTES
    parts = []
    for name in names:
        path = directory / name
        info = _regular(path)
        if info.st_size != min(remaining, _PART_BYTES):
            raise ValueError("Incorrect snapshot part length")
        parts.append((path, info))
        remaining -= info.st_size
    ciphertext = b"".join(_read(path, info) for path, info in parts)
    try:
        data = AESGCM(key).decrypt(nonce, ciphertext, header)
    except InvalidTag as error:
        raise ValueError("Snapshot authentication failed") from error
    return _decode(data)
