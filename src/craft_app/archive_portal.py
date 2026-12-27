"""Trusted caller for a separately provisioned synthetic Archive completion pilot."""

from contextlib import closing, contextmanager, nullcontext
from math import isfinite
import sqlite3
from threading import Lock

from craft_shared.request import RequestScope

from .archive import ArchiveRegistrationError, ArchiveService, ArchiveUnavailable, _Denied
from .archive_completion import CompletionApproval, OperationStore, _binding_digest, _hex
from .archive_handoff import CatalogArea, _area_lock_path, _load
from .store import Store, _regular


class ArchiveCompletionPilot:
    """Run FORT-10 and FORT-13 for one trusted, single-writer fixture.

    The caller provisions and protects the area and operation store offline.
    It opens a separate in-memory authority using the fixture's stable issuer
    and actor. A fresh request token, current approval lease and live portal
    check are required. No web input selects the operation or its documents.
    """

    def __init__(self, service, *, actor, reference, operation, documents, area,
                 operations, pin_approvals):
        if (type(service) is not ArchiveService or type(service._authority) is not Store
                or service._authority._connect is not None
                or type(area) is not CatalogArea or type(operations) is not OperationStore
                or not _hex(reference, 32) or not _hex(operation, 32) or not actor
                or type(documents) is not tuple or len(documents) != 2 or not callable(pin_approvals)
                or any(type(row) is not tuple or len(row) != 4 or not _hex(row[0], 32)
                       or not _hex(row[1], 64) or any(type(value) is not str or not value for value in row[2:])
                       for row in documents)
                or any(len({row[column] for row in documents}) != len(documents) for column in (0, 1))):
            raise ValueError("A separate, explicitly approved synthetic completion fixture is required.")
        self._service = service
        self._actor, self._reference, self._operation = actor, reference, operation
        self._documents, self._area, self._operations = documents, area, operations
        self._pin = pin_approvals
        self._lock = Lock()

    def available(self, token, reference, *, check):
        """Check the current binding without creating catalog or operation rows."""
        try:
            with self._lock, RequestScope() as scope, self._approvals(reference, check) as lookup:
                self._state(token, scope, lookup)
            return True
        except Exception:
            return False

    def register(self, token, reference, *, check):
        """Return a path-free acknowledgement after durable completion or confirmation."""
        try:
            with self._lock, RequestScope() as scope, self._approvals(reference, check) as lookup:
                confirmed, registered = self._state(token, scope, lookup)

                def load(actor, key):
                    if actor != self._actor:
                        raise PermissionError
                    return lookup(key).approval

                def pin(actor, operation):
                    if (actor, operation) != (self._actor, self._operation):
                        raise PermissionError
                    # The outer request still holds the real approval lease.
                    return nullcontext(lookup)

                if not confirmed:
                    # Check existing registrations before adding a missing one.
                    for key, _, _, _ in sorted(self._documents, key=lambda row: row[1] not in registered):
                        with RequestScope() as registration:
                            self._service.register_batch_document(
                                token, key, registration, area=self._area, load_approval=load)
                receipt = self._service.complete_batch(
                    token, self._operation, self._documents, scope, area=self._area,
                    operations=self._operations, pin_approvals=pin, confirm_only=confirmed is not None)
                if not _hex(receipt, 32) or self._state(token, scope, lookup)[0] != receipt:
                    raise _Denied("receipt_unconfirmed")
                _live(check)
            return {"ok": True}
        except (ArchiveUnavailable, ArchiveRegistrationError):
            raise
        except _Denied as error:
            raise self._unavailable(error.cause) from None
        except PermissionError:
            raise self._unavailable("access") from None
        except Exception:
            raise self._unavailable("unknown") from None

    def diagnostic(self, reference):
        """Resolve a safe event for the trusted host holding this provider."""
        return self._service.diagnostic(reference)

    def _unavailable(self, cause):
        return ArchiveUnavailable(self._service._record("complete_archive_pilot", cause))

    @contextmanager
    def _approvals(self, reference, check):
        _live(check)
        if reference != self._reference:
            raise PermissionError
        with self._pin(self._actor, self._operation) as lookup:
            def current(key):
                _live(check)
                approval = lookup(key)
                if (type(approval) is not CompletionApproval
                        or type(approval.expires_at) not in (int, float)
                        or not isfinite(approval.expires_at)
                        or approval.expires_at <= self._service._authority.now()):
                    raise PermissionError
                return approval

            yield current

    def _state(self, token, scope, lookup):
        from craft_archive import transfer
        from craft_archive.batches import DocumentApproval

        service, area = self._service, self._area
        decision = service._decision(token, scope)
        if decision[0] != self._actor:
            raise PermissionError
        approvals = []
        with service._lock:
            bound = None
            for key, job, year, supplier in self._documents:
                current = lookup(key)
                approval, binding, _ = _load(service, token, scope, key, lambda *_: current.approval,
                                              DocumentApproval, decision=decision)
                if (current.transfer_job != job or (approval.year, approval.supplier) != (year, supplier)
                        or (bound is not None and binding is not bound)
                        or area.root not in approval.document.target.parents):
                    raise _Denied("operation_binding")
                approvals.append((approval, job))
                bound = binding
            lock = _area_lock_path(area, transfer)
            area_key = lock.stem.removeprefix("caller-")
            binding = _binding_digest(service, bound.scan, area_key, transfer._directory(area.journal),
                                      self._operation, self._actor, approvals)

        self._operations._check_paths()
        with closing(sqlite3.connect(self._operations._database.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            if db.execute("PRAGMA user_version").fetchone() != (1,):
                raise _Denied("operation_store")
            saved = db.execute("SELECT id, digest FROM operations LIMIT 2").fetchall()
            if saved not in ([], [(self._operation, binding)]):
                raise _Denied("operation_binding")
        _regular(area.database)
        with closing(sqlite3.connect(area.database.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            db.execute("BEGIN")
            if db.execute("PRAGMA user_version").fetchone() != (2,):
                raise _Denied("catalog_set_unconfirmed")
            receipts = db.execute("SELECT area_key, operation_id, binding_digest, receipt "
                                  "FROM batch_completions LIMIT 2").fetchall()
            if receipts and (len(receipts) != 1 or not saved
                             or receipts[0][:3] != (area_key, self._operation, binding)
                             or not _hex(receipts[0][3], 32)):
                raise _Denied("receipt_unconfirmed")
            jobs = {row[0] for row in db.execute("SELECT job FROM occurrences LIMIT 3")}
            if jobs - {job for _, job, _, _ in self._documents}:
                raise _Denied("catalog_set_unconfirmed")
        return receipts[0][3] if receipts else None, jobs


def _live(check):
    result = check()
    if result is not None and result is not True:
        raise PermissionError
