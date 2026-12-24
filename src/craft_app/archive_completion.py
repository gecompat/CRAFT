"""Trusted local completion of an already stored and registered batch."""

from contextlib import ExitStack, closing
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from math import isfinite
import os
from pathlib import Path
import re
import sqlite3

from ._installer_uninstall import _root_path
from .archive import ArchiveRegistrationError, _check_scope, _Denied
from .archive_handoff import CatalogApproval, CatalogArea, _area_lock_path, _load
from .store import Store, _check_directory, _regular


_COMMIT_RESERVE = 5


def _hex(value, size):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{%d}" % size, value) is not None


class OperationStore:
    """Keep immutable operation bindings in a dedicated local private directory.

    On Windows, trusted setup must provide an operator-only directory ACL.
    """

    def __init__(self, directory):
        self._directory = _root_path(Path(directory))
        self._database = self._directory / "archive-operations.sqlite"
        self._identity = self._directory_info()

    def _directory_info(self):
        _check_directory(self._directory)
        info = self._directory.lstat()
        if not info.st_ino or (os.name == "posix" and
                               (info.st_uid != os.geteuid() or info.st_mode & 0o077)):
            raise ValueError("Use a private local operation directory.")
        return info

    def _check_paths(self):
        _root_path(self._directory)
        if not os.path.samestat(self._directory_info(), self._identity):
            raise ValueError("Operation directory changed.")
        for suffix in ("", "-journal", "-wal", "-shm"):
            path = self._database.with_name(self._database.name + suffix)
            try:
                info = _regular(path)
            except FileNotFoundError:
                if suffix:
                    continue
                raise
            if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
                raise ValueError("Use private operation storage.")

    def initialize(self):
        """Create version 1 once in a newly provisioned, empty directory."""
        if not os.path.samestat(self._directory_info(), self._identity) or any(self._directory.iterdir()):
            raise ValueError("Initialize operation storage in an empty private directory.")
        os.close(os.open(self._database, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
        self._check_paths()
        with closing(sqlite3.connect(self._database.as_uri() + "?mode=rw", uri=True)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE operations (id TEXT PRIMARY KEY, digest TEXT NOT NULL)")
            db.execute("PRAGMA user_version=1")

    def _bind(self, operation_id, binding, *, confirm_only):
        if not _hex(operation_id, 32) or not _hex(binding, 64):
            raise _Denied("input")
        self._check_paths()
        mode = "ro" if confirm_only else "rw"
        with closing(sqlite3.connect(self._database.as_uri() + "?mode=" + mode, uri=True)) as db, db:
            db.execute("BEGIN" if confirm_only else "BEGIN IMMEDIATE")
            if db.execute("PRAGMA user_version").fetchone() != (1,):
                raise ValueError("Unsupported operation store.")
            if not confirm_only:
                db.execute("INSERT OR IGNORE INTO operations VALUES (?, ?)", (operation_id, binding))
            found = db.execute("SELECT digest FROM operations WHERE id=?", (operation_id,)).fetchone()
            if found != (binding,):
                raise _Denied("operation_binding")


@dataclass(frozen=True, repr=False)
class CompletionApproval:
    """Current operator approval for one output and its confirmed transfer."""

    approval: CatalogApproval
    transfer_job: str
    expires_at: float


def _binding_digest(service, scan, area_key, journal_identity, operation_id, actor, approved):
    first = approved[0][0]
    source = first.document.source
    layout, pages, plan = scan._archive_layout()
    letters = dict(plan.letters)
    if plan.pending or plan.excluded:
        raise _Denied("revision")
    rows = []
    for approval, transfer_job in approved:
        doc = approval.document
        if (doc.source != source or str(doc.source.path) != str(source.path) or doc.layout != layout
                or approval.revision != first.revision or doc.letter not in letters
                or tuple(pages[index - 1].number for index in letters[doc.letter]) != approval.physical_pages
                or type(doc.output) is not bytes or not doc.output
                or sha256(doc.output).hexdigest() != doc.revision):
            raise _Denied("revision")
        rows.append((transfer_job, doc.letter, str(doc.target), approval.physical_pages,
                     doc.rule, doc.revision, approval.year, approval.supplier))
    approved_letters = {row[1] for row in rows}
    if (approved_letters != letters.keys() or len(approved_letters) != len(rows)
            or len({row[2].casefold() for row in rows}) != len(rows)):
        raise _Denied("input")
    descriptor = [1, service._issuer, actor, operation_id, area_key, journal_identity,
                  {**asdict(source), "path": str(source.path)},
                  first.revision, [asdict(page) for page in pages], asdict(plan), sorted(rows)]
    return sha256(json.dumps(descriptor, sort_keys=True, separators=(",", ":"), allow_nan=False)
                  .encode("ascii")).hexdigest()


def _catalog_failure(service, cause="unknown"):
    message = ("Archive completion could not be confirmed. "
               "Reconcile the approved outputs and the existing catalog receipt before retrying.")
    reference = service._record("complete_batch", cause, category="verification", stage="catalog",
                                message=message, public_message=message)
    return ArchiveRegistrationError(message, reference)


def complete_batch(service, token, operation_id, documents, scope, area, operations,
                   pin_approvals, confirm_only):
    from craft_archive import transfer
    from craft_archive.batches import BatchArchive, DocumentApproval
    from craft_archive.catalog import Catalog, CatalogError
    from craft_archive.diagnostics import ArchiveUnavailable as CatalogUnavailable

    if (type(area) is not CatalogArea or type(operations) is not OperationStore
            or not callable(pin_approvals) or type(confirm_only) is not bool
            or not _hex(operation_id, 32) or type(documents) is not tuple or not documents
            or any(type(row) is not tuple or len(row) != 4 or not _hex(row[0], 32)
                   or not _hex(row[1], 64) or any(type(value) is not str or not value for value in row[2:])
                   for row in documents)
            or any(len({row[index] for row in documents}) != len(documents) for index in (0, 1))):
        raise _Denied("input")
    authority = service._authority
    if type(authority) is not Store or authority._connect is not None:
        raise _Denied("authority")  # The pilot uses a single local authority.
    actor, _, _ = service._decision(token, scope)
    pinned_state = None
    denial = None
    boundary_checked = False

    with ExitStack() as locks:
        lock = _area_lock_path(area, transfer)
        try:
            locks.enter_context(transfer._file_lock(lock))
        except OSError:
            raise _Denied("exclusive_control_unconfirmed") from None
        locks.enter_context(service._lock)
        if _area_lock_path(area, transfer) != lock:
            raise _Denied("revision")
        _regular(area.database)
        area_key = lock.stem.removeprefix("caller-")
        journal_identity = transfer._directory(area.journal)
        try:
            lookup = locks.enter_context(pin_approvals(actor, operation_id))
        except PermissionError:
            raise _Denied("access") from None

        def live():
            nonlocal denial
            try:
                _check_scope(scope)
                now = authority.now()
                if pinned_state is None:
                    decision = service._decision(token, scope)
                else:
                    owner, granted, revision = service._resolve(pinned_state, token, now)
                    _, lasting, _ = service._resolve(pinned_state, token, now + _COMMIT_RESERVE)
                    decision = owner, granted & lasting, revision
                if decision[0] != actor:
                    raise _Denied("access")
                approved = []
                selected = None
                for key, job, year, supplier in documents:
                    current = lookup(key)
                    if (type(current) is not CompletionApproval or current.transfer_job != job
                            or type(current.expires_at) not in (int, float)
                            or not isfinite(current.expires_at)):
                        raise _Denied("access")
                    if current.expires_at <= now + (_COMMIT_RESERVE if pinned_state is not None else 0):
                        raise _Denied("approval_expiry")
                    item, bound, _ = _load(service, token, scope, key, lambda *_: current.approval,
                                           DocumentApproval, decision=decision)
                    if (item.year, item.supplier) != (year, supplier) or area.root not in item.document.target.parents:
                        raise _Denied("access")
                    if selected is not None and bound is not selected:
                        raise _Denied("revision")
                    selected = bound
                    approved.append((item, job))
                binding = _binding_digest(service, selected.scan, area_key, journal_identity,
                                          operation_id, actor, approved)
                return selected, binding, dict(zip((row[0] for row in documents), approved))
            except PermissionError:
                denial = "access"
                raise _Denied(denial) from None
            except _Denied as error:
                denial = error.cause
                raise

        bound, binding, initial = live()
        try:
            operations._bind(operation_id, binding, confirm_only=confirm_only)
        except (OSError, sqlite3.Error, ValueError):
            raise _Denied("operation_store") from None

        def active():
            nonlocal denial
            current, digest, entries = live()
            if current is not bound or digest != binding:
                denial = "operation_binding"
                raise _Denied(denial)
            return entries

        def load_document(requested_actor, key):
            entries = active()
            if requested_actor == actor and key in entries:
                return entries[key][0].document

        def authorize_document(requested_actor, source, requested, pages, actions):
            found = active().get(requested.approval_id)
            if requested_actor != actor or found is None:
                return False
            approval, _ = found
            return (source == approval.document.source and approval.document == requested
                    and actions == ("inspect", "copy") and pages == approval.physical_pages)

        def authorize_catalog(requested_actor, actions, occurrences):
            if requested_actor != actor or actions != ("register",) or not occurrences:
                return False
            expected = {(job, item.document.source.key, item.document.source.revision, item.physical_pages,
                         str(item.document.target), item.document.revision, item.year, item.supplier)
                        for item, job in active().values()}
            found = {(item.job, item.provenance.source, item.provenance.revision, item.provenance.pages,
                      str(item.entry.path), item.entry.revision, item.entry.year, item.entry.supplier)
                     for item in occurrences}
            return len(found) == len(occurrences) and found <= expected

        def before_commit():
            nonlocal pinned_state, boundary_checked, denial
            if pinned_state is None:
                _, pinned_state = locks.enter_context(authority.pinned())
            if _area_lock_path(area, transfer) != lock or transfer._directory(area.journal) != journal_identity:
                denial = "revision"
                raise _Denied(denial)
            active()
            boundary_checked = True

        batch = BatchArchive(bound.scan, next(iter(initial.values()))[0].document.source, area.journal,
                             current_source=lambda: next(iter(active().values()))[0].document.source,
                             load_approval=load_document, authorize=authorize_document)
        events = []
        try:
            with Catalog(area.database, area.root, authorize=authorize_catalog, diagnostics=events.append) as catalog:
                receipt = catalog.complete_batch(actor, batch, documents, operation_id=operation_id,
                                                 area_key=area_key, binding_digest=binding,
                                                 confirm_only=confirm_only, before_commit=before_commit)
        except (CatalogUnavailable, CatalogError) as error:
            _check_scope(scope)
            event = events[-1] if events and events[-1].reference == error.notice.reference else None
            if denial is not None:
                raise _Denied(denial) from None
            if isinstance(error, CatalogUnavailable):
                cause = event.cause if event and event.cause in {
                    "receipt_unconfirmed", "catalog_set_unconfirmed", "completed_transfer_unconfirmed"
                } else "access"
                raise _Denied(cause) from None
            cause = event.cause if event and event.cause in {
                "completion_not_enabled", "catalog_conflict"
            } else "unknown"
            raise _catalog_failure(service, cause) from None
        if not boundary_checked or not (_hex(receipt, 32) or _hex(receipt, 64)):
            raise _catalog_failure(service)
        return receipt
