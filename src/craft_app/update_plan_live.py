"""Durable traffic control for a one-host SQL catalog update plan."""

from contextlib import ExitStack, closing, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
from threading import local
from uuid import UUID

from .service import _authority
from .store import _encode
from .update_plan import PlanError
from .update_plan_protection import SqlProtectionEvidence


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

    @contextmanager
    def _held(self, key, fingerprint=None):
        with closing(self._connect()) as db, db:
            db.execute("BEGIN")
            row = db.execute("SELECT fingerprint, evidence, released FROM plans WHERE id=?",
                             (key,)).fetchone()
            if row is None:
                yield None
                return
            if row[2] is not None or fingerprint is not None and fingerprint != row[0]:
                raise PlanError("The maintenance write boundary is no longer available.")
            evidence = json.loads(row[1])
            if not evidence:
                raise PlanError("The sealed catalog generation could not be established.")
            ids = {identity for identity, in db.execute("SELECT id FROM catalogs WHERE owner=?", (key,))}
            if ids != {entry["catalog"] for entry in evidence.values()}:
                raise PlanError("The recorded catalog scope could not be confirmed.")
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


def _digest(state):
    return sha256(_encode(state)).hexdigest()


class LiveMaintenanceBackend:
    """Preserve live SQL catalog data under a trusted, software-only package adapter.

    SqlProtectionEvidence pins independent receipts through gate release.
    Other trusted deployments may supply an affirmative verification callback.
    """

    def __init__(self, gate, deployment, catalogs, *, check_protection):
        from .update_plan_installer import InstalledReleaseBackend

        self.gate = gate
        self.deployment = deployment
        self.catalogs = dict(catalogs)
        self.check_protection = check_protection
        catalog_stores = {}
        authority_stores = {}
        for catalog, rights in self.catalogs.values():
            if (catalog._runtime != "catalog" or rights.store._runtime != "authority"
                    or catalog._identity == rights.store._identity
                    or catalog._gate is None or catalog._gate.path != gate.path
                    or rights.store._gate is not None):
                raise PlanError("Use separate live SQL stores bound to the maintenance gate.")
            if (catalog_stores.setdefault(catalog._identity, catalog) is not catalog
                    or authority_stores.setdefault(rights.store._identity, rights.store) is not rights.store):
                raise PlanError("Shared catalog bindings must use the same SQL store handles.")
        if (catalog_stores.keys() & authority_stores.keys()
                or not (isinstance(check_protection, SqlProtectionEvidence) or callable(check_protection))):
            raise PlanError("Independent live protection evidence is required.")
        if isinstance(deployment, InstalledReleaseBackend):
            binding = self.catalogs.get(deployment.instance)
            if (not isinstance(check_protection, SqlProtectionEvidence)
                    or binding is None or binding[0] is not deployment.catalog
                    or binding[1].store is not deployment.authority):
                raise PlanError("Bind the installed bundle to its SQL stores and independent SQL evidence.")

    def authorize(self, plan, approval):
        self._affected(plan)
        self.deployment.authorize(plan, approval)

    def authorize_version_rules(self, instance, approval):
        self.deployment.authorize_version_rules(instance, approval)

    def version_rules(self, instance):
        return self.deployment.version_rules(instance)

    def observe(self, instance):
        return self.deployment.observe(instance)

    def _affected(self, plan):
        scope = {step.instance for step in plan.steps}
        if not scope or scope - self.catalogs.keys() or ":" in plan.key:
            raise PlanError("Every live plan step requires an explicit catalog binding.")
        return sorted(scope)

    @contextmanager
    def _pin(self, names, expected=None):
        with ExitStack() as stack:
            evidence = {}
            pins, proofs = {}, {}
            # Authority before catalog, matching request admission. One pin per
            # store identity even when several software components share it.
            for name in names:
                _, rights = self.catalogs[name]
                store = rights.store
                if store._identity not in pins:
                    _, current = stack.enter_context(store._pinned(verify=True))
                    pins[store._identity] = _authority(current)
            for name in names:
                catalog, rights = self.catalogs[name]
                current = pins[rights.store._identity]
                verifier = self.check_protection
                if isinstance(verifier, SqlProtectionEvidence):
                    pair = catalog._identity, rights.store._identity
                    if pair not in proofs:
                        proofs[pair] = stack.enter_context(verifier.pin(rights.store, current, catalog=catalog))
                    confirmed = proofs[pair]
                else:
                    confirmed = verifier(name, current)
                if confirmed is not True:
                    raise PlanError(f"Current protection could not be confirmed for {name}.")
                if catalog._identity not in pins:
                    pins[catalog._identity] = stack.enter_context(catalog._pinned(verify=True))
                generation, data = pins[catalog._identity]
                if (set(data.get("deleted", ())) - set(current["retired"])
                        or set(data.get("items", ())) & set(current["retired"])):
                    raise PlanError(f"Unreconciled catalog deletions for {name}.")
                live = {"catalog": catalog._identity, "authority": rights.store._identity,
                        "generation": generation, "data": _digest(data), "issuer": current["issuer"],
                        "rights_revision": current["revision"], "rights": _digest(current)}
                if expected is not None:
                    prior = expected.get(name)
                    if prior is None or any(prior[field] != live[field] for field in
                                            ("catalog", "authority", "generation", "data", "issuer")):
                        raise PlanError(f"The confirmed catalog generation changed for {name}.")
                    if (live["rights_revision"] < prior["rights_revision"]
                            or live["rights_revision"] == prior["rights_revision"]
                            and live["rights"] != prior["rights"]):
                        raise PlanError(f"The confirmed protection history changed for {name}.")
                evidence[name] = live
            yield evidence

    def check(self, step, current, target, *, mode, operation, origin):
        key, _, _ = operation.partition(":")
        with self.gate._held(key) as evidence:
            with self._pin([step.instance], evidence):
                self.deployment.check(step, current, target, mode=mode, operation=operation,
                                      origin=origin)

    def quiesce(self, plan):
        scope = self._affected(plan)
        identities = {self.catalogs[name][0]._identity for name in scope}
        self.gate._seal(plan, identities, lambda: self._pin(scope))
        self.deployment.quiesce(plan)

    def switch(self, step, current, target, *, mode, operation, origin):
        key, _, _ = operation.partition(":")
        with self.gate._held(key) as evidence:
            if evidence is None:
                raise PlanError("Close the catalog write boundary before switching packages.")
            with self._pin(sorted(evidence), evidence):
                self.deployment.switch(step, current, target, mode=mode, operation=operation,
                                       origin=origin)

    def effect(self, step, current, origin, operation):
        return self.deployment.effect(step, current, origin, operation)

    def verify(self, plan, versions):
        with self.gate._held(plan.key, plan.fingerprint) as evidence:
            if evidence is None or set(evidence) != set(self._affected(plan)):
                raise PlanError("The maintenance catalog scope could not be confirmed.")
            with self._pin(sorted(evidence), evidence):
                self.deployment.verify(plan, versions)

    def release(self, plan, versions):
        scope = self._affected(plan)
        identities = {self.catalogs[name][0]._identity for name in scope}

        @contextmanager
        def verify(evidence):
            if set(evidence) != set(scope):
                raise PlanError("The maintenance catalog scope could not be confirmed.")
            with self._pin(scope, evidence):
                self.deployment.quiesce(plan)
                self.deployment.verify(plan, versions)
                self.deployment.release(plan, versions)
                yield

        self.gate._release(plan, identities, versions, verify)
