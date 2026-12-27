"""Optimistic metadata storage and authenticated, portable metadata snapshots.

Callers provide JSON metadata only. Keep source paths, document contents and
plaintext credentials out of the state. Local account verifiers belong only in
the live rights authority. The snapshot key is supplied separately.
"""

import json
import os
import stat
import time
from contextlib import contextmanager, nullcontext
from math import nextafter
from pathlib import Path
from threading import Lock
from typing import Callable
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .authority import window
from .sql_search import SCHEMA, SQL_NOW, _database, project, verify_store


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


class CommitWindowClosed(PermissionError):
    """The store clock is outside the permitted window for this write."""


class StaleGeneration(RuntimeError):
    """The compared generation was already different and no write was attempted."""


class CommitNotApplied(RuntimeError):
    """A timed SQL write ended before the transaction attempted to commit."""


class CommitOutcomeUnknown(RuntimeError):
    """A timed SQL write reached the commit boundary without a reliable result."""


class Store:
    """One generation per complete state, in memory or a dedicated SQL Server DB.

    A connection factory must create fresh pymssql connections to the intended
    database. The SQL constructor provisions schema. Use open for runtime access.
    """

    def __init__(self, connect: Callable | None = None):
        self._connect = connect
        self._runtime = None
        self._gate = None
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
                cursor.execute(SCHEMA)
                self._database, self._identity = cursor.fetchone()

    @classmethod
    def open(cls, connect: Callable, *, database: str, store_id: str, role: str, gate=None):
        """Verify and open an existing SQL catalog or authority without provisioning."""
        _database(database)
        if (not callable(connect) or role not in ("catalog", "authority")
                or gate is not None and role != "catalog"):
            raise ValueError("Invalid SQL store settings")
        if type(store_id) is not str:
            raise ValueError("Expected a configured SQL store identifier")
        store_id = UUID(store_id)
        if not store_id.int:
            raise ValueError("Invalid SQL store identifier")
        store = cls.__new__(cls)
        store._connect = connect
        store._runtime = role
        store._gate = gate
        store._database, store._identity = database, str(store_id)
        with store._transaction() as cursor:
            verify_store(cursor, catalog=role == "catalog")
        if gate is not None:
            gate.confirm_binding(store._identity)
        return store

    def _verify_connection(self, cursor):
        if self._runtime is not None:
            cursor.execute("""
                SELECT DB_NAME(), CONVERT(varchar(36),store_id)
                FROM dbo.craft_search_state WHERE singleton=1;
            """)
            rows = cursor.fetchmany(2)
            if (len(rows) != 1 or rows[0][0] != self._database
                    or not isinstance(rows[0][1], str) or rows[0][1].lower() != self._identity):
                raise PermissionError("Unconfirmed SQL store")

    def now(self) -> float:
        """Use the same clock for SQL session issuance and SQL request admission."""
        if self._connect is None:
            return time.time()
        with self._transaction() as cursor:
            return self._sql_now(cursor)

    @staticmethod
    def _sql_now(cursor) -> float:
        cursor.execute("SELECT " + SQL_NOW)
        return cursor.fetchone()[0]

    @contextmanager
    def request(self, authority, token, *, action, query=None, fulltext=False, clock=None, touch_activity=True):
        """Bind one bounded read, optionally leaving activity recording to the adapter."""
        from .search import request
        with self._traffic(), request(
                self, authority, token, action, query, fulltext, clock, touch_activity=touch_activity) as active:
            yield active

    def _traffic(self):
        return nullcontext() if self._gate is None else self._gate.admit(self._identity)

    @contextmanager
    def _transaction(self, *, timed_write=False):
        commit_attempted = False
        try:
            connection = self._connect()
            try:
                connection.autocommit(False)
                with connection.cursor() as cursor:
                    self._verify_connection(cursor)
                    yield cursor
                commit_attempted = True
                connection.commit()
            except BaseException:
                connection.rollback()
                raise
            finally:
                connection.close()
        except Exception as exc:
            if timed_write:
                # Even a successful rollback cannot clarify a lost commit reply.
                if commit_attempted:
                    raise CommitOutcomeUnknown("The SQL commit could not be confirmed") from exc
                if not isinstance(exc, (StaleGeneration, CommitWindowClosed)):
                    raise CommitNotApplied("The SQL transaction did not reach commit") from exc
            raise

    def candidate(self, label: str) -> tuple[int, str | None]:
        """Return just the generation and exact file binding before a write decision."""
        if type(label) is not str:
            raise ValueError("Invalid label")
        if self._connect is None:
            with self._lock:
                version, data = self._row
            return version, json.loads(data).get("items", {}).get(label, {}).get("file")
        with self._traffic(), self._transaction() as cursor:
            cursor.execute("""
                DECLARE @label nvarchar(max) = %s;
                SELECT m.generation, (
                    SELECT f.[file] FROM OPENJSON(m.payload, '$.items') AS i
                    CROSS APPLY OPENJSON(i.value) WITH ([file] nvarchar(max)) AS f
                    WHERE i.[key] COLLATE Latin1_General_100_BIN2 = @label
                      AND DATALENGTH(i.[key]) = DATALENGTH(@label)
                ) FROM dbo.craft_metadata AS m WHERE m.singleton=1
            """, (label,))
            row = cursor.fetchone()
            if row is None:
                raise RuntimeError("Missing metadata row")
            return row[0], row[1]

    def load(self) -> tuple[int, dict]:
        if self._connect is None:
            with self._lock:
                version, data = self._row
        else:
            with self._traffic(), self._transaction() as cursor:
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
        with self._traffic(), self._pinned() as observed:
            yield observed

    @contextmanager
    def pinned_with_clock(self):
        """Yield generation, state and a clock usable only within this pin."""
        with self._traffic(), self._pinned_snapshot() as observed:
            yield observed

    @contextmanager
    def _pinned(self, *, verify=False):
        """Use under the deployment gate to inspect a sealed SQL catalog."""
        with self._pinned_snapshot(verify=verify) as (version, state, _):
            yield version, state

    @contextmanager
    def _pinned_snapshot(self, *, verify=False):
        if self._connect is None:
            with self._lock:
                version, data = self._row
                yield version, _decode(data), self.now
            return
        with self._transaction() as cursor:
            cursor.execute("""
                SELECT generation, payload FROM dbo.craft_metadata WITH (HOLDLOCK)
                WHERE singleton = 1
            """)
            row = cursor.fetchone()
            if row is None:
                raise RuntimeError("Missing metadata row")
            if verify:
                verify_store(cursor, catalog=self._runtime == "catalog")
            yield row[0], _decode(row[1].encode("utf-8")), lambda: self._sql_now(cursor)

    def commit(self, version: int, state: dict, *, valid_during: tuple[float, float] | None = None) -> int:
        """Compare and replace, optionally only within an exclusive-end time window.

        For timed SQL writes, distinguish a failure before COMMIT from an
        unconfirmed result once COMMIT was attempted.
        """
        if type(version) is not int or not 0 <= version < 2**63 - 1:
            raise ValueError("Invalid generation")
        if valid_during is not None:
            start, end = window(*valid_during)
            if start is None or end is None:
                raise ValueError("A timed commit requires both boundaries")
        data = _encode(state)
        if self._connect is None:
            with self._lock:
                if self._row[0] != version:
                    raise StaleGeneration("Stale generation")
                if valid_during is not None and not start <= self.now() < end:
                    raise CommitWindowClosed("The store clock is outside the permitted write window")
                self._row = (version + 1, data)
                return version + 1
        with self._traffic(), self._transaction(timed_write=valid_during is not None) as cursor:
            update = """
                UPDATE dbo.craft_metadata
                SET generation = generation + 1, payload = %s
                OUTPUT INSERTED.generation
                WHERE singleton = 1 AND generation = %s
            """
            parameters = (data.decode("utf-8"), version)
            if valid_during is not None:
                # Acquire the write lock before SQL Server evaluates the UPDATE's clock.
                cursor.execute("""
                    SELECT generation FROM dbo.craft_metadata WITH (XLOCK, HOLDLOCK)
                    WHERE singleton = 1
                """)
                observed = cursor.fetchone()
                if observed is None:
                    raise RuntimeError("Missing metadata row")
                if observed[0] != version:
                    raise StaleGeneration("Stale generation")
                # SQL_NOW is a float. Use the preceding representable value to
                # express the exclusive end in one BETWEEN predicate.
                update += f" AND {SQL_NOW} BETWEEN CONVERT(float, %s) AND CONVERT(float, %s)"
                parameters += (repr(float(start)), repr(nextafter(float(end), float("-inf"))))
            cursor.execute(update, parameters)
            row = cursor.fetchone()
            if row is None:
                if valid_during is not None:
                    raise CommitWindowClosed("The store clock is outside the permitted write window")
                raise RuntimeError("Stale generation")
            if "items" in state or "grants" not in state:
                project(cursor, row[0], state)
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
