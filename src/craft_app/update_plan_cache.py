"""Private, installation-local storage for approved offline wheel bundles."""

from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile

from . import installer
from ._installer_packages import _index
from ._installer_uninstall import _identity, _mounts, _root_path, _snapshot
from .update_plan import PlanError
from .update_plan_packages import WheelBundle, removable


class FilePackageCache:
    """Keep immutable wheel bundles in a dedicated private local directory.

    The installation's authority supplies artifact admission and a
    pinned_usage(approval) context manager. On each entry it must authorize
    cleanup and pin a complete CacheSnapshot of current usage and policies,
    including other consumers, until exit. Uncertain usage must stay protected.
    """

    def __init__(self, directory, *, allows_artifact, pinned_usage, upstream=None):
        self.directory = _root_path(Path(directory))
        info = self.directory.lstat()
        self._root_identity = _identity(info)
        if (self._root_identity[0] != "directory"
                or os.name == "posix" and (info.st_mode & 0o077 or info.st_uid != os.geteuid())):
            raise PlanError("Use a private local package cache directory.")
        self._allows_artifact = allows_artifact
        self._pinned_usage = pinned_usage
        self._upstream = upstream
        with self._open(initialize=True):
            pass

    @contextmanager
    def _open(self, *, initialize=False):
        self._check_root()
        lock = self.directory / "cache.lock"
        database = self.directory / "cache.sqlite3"
        for path in (lock, database, database.with_name(database.name + "-journal")):
            try:
                if _identity(path.lstat())[0] != "file":
                    raise PlanError("Cache control paths must be private regular files.")
            except FileNotFoundError:
                if not initialize and path in (lock, database):
                    raise PlanError("Cache ownership information is missing.") from None
        with installer._lock(lock, existing=not initialize):
            self._check_root()
            binding = json.dumps([str(self.directory), self._root_identity, _identity(lock.lstat())])
            if initialize and not database.exists():
                if set(self.directory.iterdir()) != {lock}:
                    raise PlanError("Initialize the package cache in an empty directory.")
                os.close(os.open(database, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
            with closing(sqlite3.connect(database.as_uri() + "?mode=rw", uri=True)) as db:
                db.execute("PRAGMA synchronous=FULL")
                if initialize:
                    with db:
                        db.execute("CREATE TABLE IF NOT EXISTS binding (root TEXT PRIMARY KEY)")
                        if not db.execute("SELECT 1 FROM binding").fetchone():
                            if set(self.directory.iterdir()) != {lock, database}:
                                raise PlanError("Cache ownership information is missing.")
                            db.execute("INSERT INTO binding VALUES (?)", (binding,))
                        db.execute("""CREATE TABLE IF NOT EXISTS bundles (
                            artifact TEXT PRIMARY KEY, ownership TEXT NOT NULL,
                            retiring INTEGER NOT NULL DEFAULT 0
                        )""")
                if db.execute("SELECT root FROM binding").fetchall() != [(binding,)]:
                    raise PlanError("The package cache directory binding changed.")
                yield db

    def _check_root(self):
        if (_root_path(self.directory) != self.directory
                or _snapshot(self.directory, _mounts()) != self._root_identity):
            raise PlanError("The package cache directory binding changed.")

    @staticmethod
    def _artifact(artifact):
        if not isinstance(artifact, str) or not re.fullmatch("[0-9a-f]{64}", artifact):
            raise PlanError("Expected an approved wheel manifest identity.")
        return artifact

    def allows_artifact(self, artifact):
        return self._allows_artifact(self._artifact(artifact)) is True

    def permits(self, artifact, source):
        return (self._upstream is not None and self._upstream.allows_artifact(artifact)
                and self._upstream.permits(artifact, source))

    def fetch(self, artifact, source):
        if not self.allows_artifact(artifact) or not self.permits(artifact, source):
            raise PlanError("The selected package source is restricted.")
        bundle = self._upstream.fetch(artifact, source)
        if bundle.artifact != artifact:
            raise PlanError("The supplied package does not match the selected release.")
        return self._store(bundle, source=source)

    def _admit(self, artifact):
        if not self.allows_artifact(artifact):
            raise PlanError("The selected package is restricted.")

    def store(self, bundle):
        """Publish a verified private copy of only the manifest and its wheels."""
        return self._store(bundle)

    def _store(self, bundle, *, source=None):
        artifact = self._artifact(bundle.artifact)
        with self._open() as db:
            self._admit_import(artifact, source)
            existing = self._local(db, artifact)
            if existing is not None:
                existing.check()
                self._admit_import(artifact, source)
                return existing
            bundle.check()
            document = _index(installer.read(bundle.manifest))
            path = Path(tempfile.mkdtemp(prefix="bundle-", dir=self.directory))
            files = [path / "manifest.json", *(path / name for name in document["wheels"])]
            cached = WheelBundle(path, files[0], artifact)
            try:
                installer._write(files[0], document)
                for target in files[1:]:
                    with (bundle.wheelhouse / target.name).open("rb") as wheel:
                        with open(target, "xb", opener=installer._private) as destination:
                            shutil.copyfileobj(wheel, destination)
                            destination.flush()
                            os.fsync(destination.fileno())
                cached.check()
                mounts = _mounts()
                ownership = {"path": path.name, "directory": _snapshot(path, mounts),
                             "files": {p.name: _snapshot(p, mounts) for p in files}}
                self._admit_import(artifact, source)
            except BaseException:
                for target in files:
                    target.unlink(missing_ok=True)
                path.rmdir()
                raise
            # A commit failure can have an uncertain outcome. Preserve the copy
            # so that a committed ownership record can still refer to it.
            with db:
                db.execute("INSERT INTO bundles (artifact, ownership) VALUES (?, ?)",
                           (artifact, json.dumps(ownership, sort_keys=True)))
            return cached

    def _admit_import(self, artifact, source):
        self._admit(artifact)
        if source is not None and not self.permits(artifact, source):
            raise PlanError("The selected package source is restricted.")

    @staticmethod
    def _row(db, artifact):
        return db.execute("SELECT ownership, retiring FROM bundles WHERE artifact = ?",
                          (artifact,)).fetchone()

    def _inspect(self, record, *, retiring):
        self._check_root()
        if not re.fullmatch(r"bundle-[a-z0-9_]+", record["path"]):
            raise PlanError("Invalid cached package path binding.")
        path = self.directory / record["path"]
        mounts = _mounts()
        try:
            identity = _snapshot(path, mounts)
        except FileNotFoundError:
            if retiring:
                return path, ()
            raise
        if identity != record["directory"] or identity[0] != "directory":
            raise PlanError("The cached package directory binding changed.")
        entries = tuple(sorted(path.iterdir()))
        expected = record["files"]
        if not retiring and {entry.name for entry in entries} != expected.keys():
            raise PlanError("The cached package inventory changed.")
        for entry in entries:
            if entry.name not in expected or _snapshot(entry, mounts) != expected[entry.name]:
                raise PlanError("The cached package file binding changed.")
        return path, entries

    def _local(self, db, artifact):
        row = self._row(db, artifact)
        if row is None:
            return None
        if row[1]:
            raise PlanError("Package removal is pending. Reconcile cleanup before using it.")
        path, _ = self._inspect(json.loads(row[0]), retiring=False)
        return WheelBundle(path, path / "manifest.json", artifact)

    def local(self, artifact):
        with self._open() as db:
            self._admit(artifact)
            return self._local(db, artifact)

    @contextmanager
    def borrow(self, artifact):
        """Pin a checked local package for the duration of synchronous use."""
        with self._open() as db:
            self._admit(artifact)
            bundle = self._local(db, artifact)
            if bundle is None:
                raise PlanError("The required package is unavailable offline.")
            bundle.check()
            self._admit(artifact)
            yield bundle

    def _prune(self, approval, *, now, protected):
        """Retire at most one owned bundle at a time under pinned current usage."""
        with self._open() as db:
            with self._pinned_usage(approval) as snapshot:
                candidates = [(package, self._row(db, package.artifact))
                              for package in removable(snapshot, now=now, protected=protected)]
            removed = []
            for package, row in candidates:
                if row is None:
                    continue
                with self._pinned_usage(approval) as fresh:
                    if (package not in removable(fresh, now=now, protected=protected)
                            or self._row(db, package.artifact) != row):
                        continue
                    record = json.loads(row[0])
                    try:
                        path, entries = self._inspect(record, retiring=bool(row[1]))
                    except (PlanError, installer.InstallationError, FileNotFoundError):
                        continue
                    with db:
                        db.execute("UPDATE bundles SET retiring = 1 WHERE artifact = ?",
                                   (package.artifact,))
                    for entry in entries:
                        self._check_root()
                        if (_snapshot(path, _mounts()) != record["directory"]
                                or _snapshot(entry, _mounts()) != record["files"][entry.name]):
                            raise PlanError("The cached package binding changed during cleanup.")
                        entry.unlink()
                    self._check_root()
                    try:
                        identity = _snapshot(path, _mounts())
                    except FileNotFoundError:
                        if not row[1]:
                            raise
                    else:
                        if identity != record["directory"]:
                            raise PlanError("The cached package directory binding changed.")
                        path.rmdir()
                    with db:
                        db.execute("DELETE FROM bundles WHERE artifact = ?", (package.artifact,))
                    removed.append(package.artifact)
            return tuple(removed)
