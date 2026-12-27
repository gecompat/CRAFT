"""Trusted local registration of one already stored synthetic batch document."""

from contextlib import ExitStack
from dataclasses import dataclass
import os
from pathlib import Path
import re

from .archive import ArchiveRegistrationError, _check_scope, _Denied


@dataclass(frozen=True)
class CatalogArea:
    """Private local paths supplied by trusted application setup."""

    root: Path
    database: Path
    journal: Path


@dataclass(frozen=True, repr=False)
class CatalogApproval:
    """A trusted caller's current approval for one exact stored output."""

    actor: str
    handle: str
    revision: int
    document: object
    physical_pages: tuple[int, ...]
    grants: tuple[str, str, str]  # Inspection, copying and catalog registration.
    year: str
    supplier: str


def _area_lock_path(area, storage):
    for path in (area.root, area.database, area.journal):
        storage._safe_path(path)
    parent = area.database.parent
    if area.root == parent or area.root in area.database.parents:
        raise _Denied("input")
    identities = (storage._directory(area.root), storage._directory(parent))
    storage._directory(area.journal)
    if os.name == "posix":
        info = parent.lstat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise _Denied("input")
    key = storage._key([*identities, os.path.normcase(area.database.name)])
    return parent / ("caller-" + key + ".lock")


def _load(service, token, scope, approval_id, load_approval, document_type, *, decision=None):
    actor, rights, policy = service._decision(token, scope) if decision is None else decision
    try:
        approval = load_approval(actor, approval_id)
    except PermissionError:
        raise _Denied("access") from None
    except Exception:
        raise _Denied("unknown") from None
    if (type(approval) is not CatalogApproval or approval.actor != actor
            or type(approval.document) is not document_type
            or approval.document.approval_id != approval_id
            or type(approval.grants) is not tuple or len(approval.grants) != 3
            or any(type(grant) is not str or not grant for grant in approval.grants)
            or len(set(approval.grants)) != 3 or not set(approval.grants) <= rights):
        raise _Denied("access")
    binding = service._binding(approval.handle)
    filing = binding.filing_grants
    if approval.grants[:2] != (filing.get("inspect"), filing.get("copy")):
        raise _Denied("access")
    assignment = binding.assignment
    source = approval.document.source
    if (type(approval.revision) is not int or approval.revision != binding.scan.revision
            or (source.key, str(source.path), source.revision)
            != (assignment.key, str(assignment.source), assignment.revision)):
        raise _Denied("revision")
    return approval, binding, policy


def _failure(service, cause, category, stage, message):
    ref = service._record("register_batch_document", cause, category=category, stage=stage, message=message)
    return ArchiveRegistrationError(message, ref)


def register_document(service, token, approval_id, scope, area, load_approval):
    # Archive remains optional for every existing CRAFT entry point.
    from craft_archive import transfer
    from craft_archive.batches import BatchArchive, DocumentApproval
    from craft_archive.catalog import Catalog, CatalogError
    from craft_archive.diagnostics import ArchiveUnavailable as CatalogUnavailable

    if (type(area) is not CatalogArea or not callable(load_approval)
            or type(approval_id) is not str or not re.fullmatch("[0-9a-f]{32}", approval_id)):
        raise _Denied("input")

    def load():
        return _load(service, token, scope, approval_id, load_approval, DocumentApproval)

    # Admit access before reporting a busy area. Then resolve the approval
    # again under the area lease and the in-process review lock.
    with service._lock:
        expected, binding, policy = load()

    denial = None

    def active():
        nonlocal denial
        try:
            current, current_binding, current_policy = load()
            if (current != expected or str(current.document.target) != str(expected.document.target)
                    or current_binding is not binding or current_policy != policy):
                raise _Denied("revision")
            return current
        except _Denied as error:
            denial = error.cause
            raise

    with ExitStack() as locks:
        try:
            lock = _area_lock_path(area, transfer)
            locks.enter_context(transfer._file_lock(lock))
        except OSError:
            raise _failure(service, "exclusive_control_unconfirmed", "verification", "caller_lease",
                           "Catalog registration did not start. Confirm exclusive access and retry registration.") from None
        locks.enter_context(service._lock)
        if _area_lock_path(area, transfer) != lock:
            raise _Denied("revision")
        approval = active()
        document = approval.document
        if area.root not in document.target.parents:
            raise _Denied("input")

        def load_document(actor, key):
            current = active()
            if actor == current.actor and key == approval_id:
                return current.document

        def authorize_document(actor, source, requested, pages, actions):
            current = active()
            return (actor == current.actor and source == current.document.source
                    and requested == current.document and pages == current.physical_pages
                    and actions == ("inspect", "copy"))

        def authorize_catalog(actor, actions, occurrences):
            current = active()
            if actor != current.actor or actions != ("register",) or len(occurrences) != 1:
                return False
            item, = occurrences
            return ((item.provenance.source, item.provenance.revision, item.provenance.pages)
                    == (document.source.key, document.source.revision, current.physical_pages)
                    and (str(item.entry.path), item.entry.revision, item.entry.year, item.entry.supplier)
                    == (str(document.target), document.revision, current.year, current.supplier))

        batch = BatchArchive(binding.scan, document.source, area.journal,
                             current_source=lambda: active().document.source,
                             load_approval=load_document, authorize=authorize_document)
        events = []
        try:
            with Catalog(area.database, area.root, authorize=authorize_catalog,
                         diagnostics=events.append) as catalog:
                return catalog.register_batch_document(approval.actor, batch, approval_id,
                                                       year=approval.year, supplier=approval.supplier)
        except CatalogUnavailable:
            _check_scope(scope)
            raise _Denied(denial or "access") from None
        except CatalogError as error:
            event = events[-1] if events and events[-1].reference == error.notice.reference else None
            if event is not None and event.cause == "placement_unverified":
                raise _failure(service, "placement_unverified", "verification", "verify_placement",
                               "Catalog registration did not finish. Verify the approved stored document and retry registration.") from None
            if event is not None and event.cause == "catalog_conflict":
                raise _failure(service, "catalog_conflict", "verification", "catalog",
                               "Catalog registration did not finish. Reconcile the approved placement and current reference.") from None
            raise _failure(service, "unknown", "catalog", "catalog",
                           "Catalog registration could not be confirmed. Reconcile the existing placement and catalog before retrying.") from None
