"""Local SQLite maintenance state shared by the installer and SQL adapter."""

from contextlib import ExitStack, closing, contextmanager
import json
import os
from pathlib import Path
import sqlite3
from threading import local
from uuid import UUID

from .update_plan import PlanError


class MaintenanceGate:
    """Keep admission and restart evidence outside the managed application data."""

    def __init__(self, path):
        path = Path(path).absolute()
        if (path != path.resolve() or not path.parent.is_dir()
                or os.name == "posix" and (
                    path.parent.stat().st_mode & 0o077
                    or path.parent.stat().st_uid != os.geteuid()
                )):
            raise PlanError("Use operator-controlled local storage for the maintenance gate.")
        self.path = path
        self._leases = local()

    @classmethod
    def create(cls, path, catalog_ids):
        """Provision once. Opening an existing deployment never creates a gate."""
        identities = {str(UUID(value)) for value in catalog_ids}
        if not identities or str(UUID(int=0)) in identities:
            raise ValueError("A maintenance gate requires registered SQL catalogs.")
        gate = cls(path)
        handle = os.open(gate.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(handle)
        with closing(gate._connect()) as db, db:
            db.execute("BEGIN EXCLUSIVE")
            db.execute("""
                CREATE TABLE plans (
                    id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, evidence TEXT NOT NULL,
                    released TEXT
                )
            """)
            db.execute("""
                CREATE TABLE catalogs (
                    id TEXT PRIMARY KEY, owner TEXT REFERENCES plans (id)
                )
            """)
            db.executemany("INSERT INTO catalogs (id) VALUES (?)",
                           [(identity,) for identity in sorted(identities)])
        return gate

    def _connect(self):
        if (self.path != self.path.resolve() or not self.path.is_file()
                or os.name == "posix" and (
                    self.path.stat().st_mode & 0o077 or self.path.stat().st_uid != os.geteuid()
                )):
            raise PlanError("The maintenance gate is unavailable.")
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=5)
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            if db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                raise PlanError("The maintenance gate requires rollback journaling.")
        except BaseException:
            db.close()
            raise
        return db

    def confirm_binding(self, catalog_id):
        """Check startup wiring without changing a catalog's admission state."""
        try:
            with closing(self._connect()) as db:
                row = db.execute("SELECT id FROM catalogs WHERE id=?", (catalog_id,)).fetchone()
        except (OSError, sqlite3.Error):
            raise PlanError("The maintenance gate is unavailable.") from None
        if row is None:
            raise PlanError("The SQL catalog is not registered with its maintenance gate.")

    @contextmanager
    def admit(self, catalog_id):
        """Hold an admission lock until this application operation has drained."""
        leases = getattr(self._leases, "catalogs", None)
        if leases is None:
            leases = self._leases.catalogs = set()
        if catalog_id in leases:
            yield
            return
        with ExitStack() as stack:
            try:
                db = stack.enter_context(closing(self._connect()))
                db.execute("BEGIN")
                row = db.execute("SELECT owner FROM catalogs WHERE id=?", (catalog_id,)).fetchone()
            except (OSError, sqlite3.Error, PlanError):
                raise PermissionError("The catalog maintenance state could not be confirmed.") from None
            if row != (None,):
                raise PermissionError("The catalog is closed for maintenance.")
            leases.add(catalog_id)
            try:
                yield
            finally:
                leases.remove(catalog_id)

    @staticmethod
    def _record(db, plan):
        row = db.execute("SELECT fingerprint, evidence, released FROM plans WHERE id=?",
                         (plan.key,)).fetchone()
        if row is not None and row[0] != plan.fingerprint:
            raise PlanError("The maintenance gate belongs to a different plan.")
        return row

    @staticmethod
    def _owns(db, plan, identities):
        actual = {row[0] for row in db.execute("SELECT id FROM catalogs WHERE owner=?", (plan.key,))}
        if actual != identities:
            raise PlanError("The recorded catalog scope could not be confirmed.")

    def _seal(self, plan, identities, capture):
        with closing(self._connect()) as db, db:
            db.execute("BEGIN EXCLUSIVE")
            row = self._record(db, plan)
            if row is not None:
                if row[2] is not None:
                    raise PlanError("The recorded maintenance plan has already opened traffic.")
                self._owns(db, plan, identities)
                if row[1] != "{}":
                    return
            else:
                db.execute("INSERT INTO plans VALUES (?, ?, ?, NULL)", (plan.key, plan.fingerprint, "{}"))
                for identity in sorted(identities):
                    cursor = db.execute("UPDATE catalogs SET owner=? WHERE id=? AND owner IS NULL",
                                        (plan.key, identity))
                    if cursor.rowcount != 1:
                        raise PlanError("A catalog is unregistered or owned by another plan.")
            # Commit the closed state before gathering evidence. Even capture
            # failures leave the affected catalogs closed across a restart.
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._owns(db, plan, identities)
            if self._record(db, plan)[1] != "{}":
                return
            with capture() as evidence:
                db.execute("UPDATE plans SET evidence=? WHERE id=?", (json.dumps(evidence), plan.key))
                db.commit()

    @staticmethod
    def _evidence(db, key, fingerprint=None):
        row = db.execute("SELECT fingerprint, evidence, released FROM plans WHERE id=?",
                         (key,)).fetchone()
        if row is None:
            return None
        if row[2] is not None or fingerprint is not None and fingerprint != row[0]:
            raise PlanError("The maintenance write boundary is no longer available.")
        evidence = json.loads(row[1])
        if not evidence:
            raise PlanError("The sealed catalog generation could not be established.")
        ids = {identity for identity, in db.execute("SELECT id FROM catalogs WHERE owner=?", (key,))}
        if ids != {entry["catalog"] for entry in evidence.values()}:
            raise PlanError("The recorded catalog scope could not be confirmed.")
        return evidence

    @contextmanager
    def _held(self, key, fingerprint=None):
        with closing(self._connect()) as db, db:
            db.execute("BEGIN")
            yield self._evidence(db, key, fingerprint)

    @contextmanager
    def _startup(self, catalog_id):
        """Check startup under the current admission boundary without admitting a request."""
        with closing(self._connect()) as db, db:
            db.execute("BEGIN")
            row = db.execute("SELECT owner FROM catalogs WHERE id=?", (catalog_id,)).fetchone()
            if row is None:
                raise PlanError("The startup catalog is not registered.")
            if row[0] is None:
                yield None
            else:
                evidence = self._evidence(db, row[0])
                if evidence is None:
                    raise PlanError("The startup maintenance boundary could not be confirmed.")
                yield evidence

    def _release(self, plan, identities, versions, verify):
        target = json.dumps({name: release.artifact for name, release in versions.items()},
                            sort_keys=True)
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = self._record(db, plan)
            if row is None:
                raise PlanError("The maintenance write boundary could not be confirmed.")
            if row[2] == target:
                return
            if row[2] is not None:
                raise PlanError("The recorded release differs from the requested state.")
            self._owns(db, plan, identities)
            with verify(json.loads(row[1])):
                db.execute("UPDATE catalogs SET owner=NULL WHERE owner=?", (plan.key,))
                db.execute("UPDATE plans SET evidence='{}', released=? WHERE id=?", (target, plan.key))
                db.commit()
