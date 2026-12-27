"""Authority-bound ARC-23 proposals and exception confirmation for a local catalog."""

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import json
import os
import re

from craft_archive import reclassify, transfer
from craft_archive.catalog import Catalog, Occurrence

from .archive import _check_scope, _Denied
from .archive_handoff import CatalogArea, _area_lock_path
from .authority import identifier
from .service import digest


def _storage(area):
    if type(area) is not CatalogArea or any(
            area.root in (*path.parents, path) or path in area.root.parents
            for path in (area.database, area.journal)):
        raise _Denied("binding")
    lock = _area_lock_path(area, transfer)
    directories = (area.root, area.database.parent, area.journal)
    files = (area.database, lock)
    identities = tuple(transfer._directory(path) for path in directories)
    identities += tuple(transfer._single(path)[:2] for path in files)
    if os.name == "nt":
        from ._windows_setup_acl import private_directories, private_files
        if not (private_directories(*directories) and private_files(*files)):
            raise _Denied("binding")
    else:
        for path in directories:
            info = path.lstat()
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise _Denied("binding")
        if any(path.lstat().st_uid != os.geteuid() for path in files):
            raise _Denied("binding")
    return lock, identities


@dataclass(frozen=True)
class CatalogPreviewBinding:
    """Trusted setup data for one issuer, actor and existing archive area.

    The grant helpers identify subjects for the ordinary CRAFT Authority
    writer. They confer no access or grants themselves.
    """

    area: CatalogArea
    owner: tuple[str, str]
    identities: tuple[tuple[int, int], ...]

    @classmethod
    def bind(cls, area, issuer, actor):
        _, identities = _storage(area)
        return cls(area, (identifier(issuer), identifier(actor)), identities)

    def verify(self):
        lock, identities = _storage(self.area)
        if identities != self.identities:
            raise _Denied("binding")
        return lock

    def _grant(self, action, resource):
        paths = self.area.root, self.area.database, self.area.journal
        data = (self.owner, tuple(path.as_posix() for path in paths), self.identities, resource)
        fingerprint = digest(json.dumps(data, ensure_ascii=True, separators=(",", ":")).encode("ascii"))
        return f"archive-preview-{action}-{fingerprint}"

    @property
    def area_grant(self):
        return self._grant("area", None)

    def occurrence_grant(self, item):
        if type(item) is not Occurrence or self.area.root not in item.entry.path.parents:
            raise _Denied("binding")
        entry = item.entry
        relative = entry.path.relative_to(self.area.root).as_posix()
        origin = item.provenance
        return self._grant("read", (entry.key, relative, entry.revision, entry.stamp, entry.rule,
                                    entry.pages, entry.year, entry.supplier, entry.manual,
                                    item.job, item.original_name, origin.source, origin.revision, origin.pages))

    def exception_grant(self, item):
        """Identify the separate direct confirmation right for an original occurrence."""
        fingerprint = digest(self.occurrence_grant(item).encode("ascii"))
        return f"archive-exception-confirm-{fingerprint}"

    def exception_selection(self, item, rule):
        """Bind an opaque selection to the current observable rule and original occurrence."""
        data = (self.exception_grant(item), rule.version, rule.by_supplier)
        return digest(json.dumps(data, ensure_ascii=True, separators=(",", ":")).encode("ascii"))

    def target_grant(self, destination):
        transfer._safe_path(destination)
        if self.area.root not in destination.parents:
            raise _Denied("binding")
        relative = destination.relative_to(self.area.root).as_posix()
        return self._grant("observe", (relative, transfer._directory(destination.parent)))


@dataclass(frozen=True, repr=False)
class BatchExceptionProof:
    """An existing confirmed batch supplied by trusted application code."""

    batch: object
    approval_id: str
    handle: str
    check: object


def _access(service, token, scope, binding):
    _check_scope(scope)
    authority = service._authority
    generation, snapshot = authority.load()

    def authorize(version, state, clock=authority.now):
        _check_scope(scope)
        if version != generation:
            raise _Denied("policy")
        actor, allowed, _ = service._resolve(state, token, clock())
        if (service._issuer, actor) != binding.owner:
            raise _Denied("access")
        direct = allowed.intersection(state["grants"][actor])
        if binding.area_grant not in direct:
            raise _Denied("access")
        return actor, direct, allowed

    actor, granted, _ = authorize(generation, snapshot)
    return authority, authorize, actor, granted


@contextmanager
def _catalog_view(binding, rule, lock, actor, granted, current, scope):
    area = binding.area
    originals, targets = {}, {}
    if binding.verify() != lock:
        raise _Denied("binding")

    def may_read(requester, actions, items):
        _check_scope(scope)
        if (requester != actor or actions != ("read",) or len(items) != 1
                or binding.occurrence_grant(items[0]) not in granted):
            return False
        item = items[0]
        originals[item.entry.key] = item
        return True

    with Catalog(area.database, area.root, authorize=may_read, read_only=True) as catalog:
        def confirm_area(requester, candidate, root):
            current()
            return (requester == actor and candidate is catalog and root == area.root
                    and binding.verify() == lock)

        def may_preview(entries, requested, root):
            allowed = current()
            if requested is not rule or root != area.root:
                raise _Denied("binding")
            for entry in entries:
                destination = rule.target(root, entry)
                try:
                    grant = binding.target_grant(destination)
                except OSError:
                    continue
                if grant in allowed:
                    targets[entry.key] = destination, grant
            return frozenset(targets)

        options = {"include_manual_exceptions": True} if hasattr(catalog, "manual_exceptions_enabled") else {}
        entries = catalog.inventory_area(actor, authorize_area=confirm_area, **options)
        movable = tuple(entry for entry in entries if not entry.manual)
        planned = {row.entry.key: row for row in reclassify.preview(
            movable, rule, area.root, area.journal, authorize=may_preview
        )}
        proposals = tuple(reclassify.Review(entry, rule, entry.path, "manual") if entry.manual else planned[entry.key]
                          for entry in entries if entry.manual or entry.key in planned)
        yield catalog, proposals, originals, targets


def preview_inventory(service, token, scope, binding, rule, deliver, *, exception_actions=False):
    if (type(binding) is not CatalogPreviewBinding or type(rule) is not reclassify.Rule
            or not callable(deliver) or type(exception_actions) is not bool):
        raise _Denied("input")
    authority, authorize, actor, granted = _access(service, token, scope, binding)
    lock = binding.verify()
    try:
        acquire_read_only = transfer._read_only_file_lock
    except AttributeError:
        # Older optional Archive installations expose only the existing writer-compatible lock.
        area_lock = transfer._file_lock(lock, create=False)
    else:
        area_lock = acquire_read_only(lock)

    def current():
        return authorize(*authority.load())[1]

    with area_lock, _catalog_view(binding, rule, lock, actor, granted, current, scope) as view:
        catalog, proposals, originals, targets = view
        enabled = getattr(catalog, "manual_exceptions_enabled", None)
        can_offer = exception_actions and callable(enabled) and enabled() is True
        with authority.pinned_with_clock() as (version, state, clock):
            _, allowed, _ = authorize(version, state, clock)
            if binding.verify() != lock:
                raise _Denied("binding")
            catalog.verify_snapshot()
            if any(grant not in allowed or binding.target_grant(path) != grant for path, grant in targets.values()):
                raise _Denied("binding")
            files = []
            for row in proposals:
                projected = {"current": row.entry.path.relative_to(binding.area.root).as_posix(), "status": row.status}
                # Legacy consumers expect a location string even for a manual row.
                # That row's destination is its current location, never a rule target.
                if row.status != "manual" or not exception_actions:
                    projected["proposed"] = row.destination.relative_to(binding.area.root).as_posix()
                if can_offer and row.status not in ("manual", "blocked"):
                    original = originals[row.entry.key]
                    if binding.exception_grant(original) in allowed:
                        projected["exceptionSelection"] = binding.exception_selection(original, rule)
                files.append(projected)
            authorize(version, state, clock)
            return deliver({"files": files})


def _hex(value, length):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{%d}" % length, value) is not None


def confirm_inventory_exception(service, token, scope, binding, rule, selection, operation_id, *,
                                check, pin_batch_proof, deliver, confirm_only):
    from craft_archive.batches import BatchArchive
    from craft_archive.catalog import CatalogError
    from craft_archive.diagnostics import ArchiveUnavailable as CatalogUnavailable

    if (type(binding) is not CatalogPreviewBinding or type(rule) is not reclassify.Rule
            or not _hex(selection, 64) or not _hex(operation_id, 32) or type(confirm_only) is not bool
            or not all(callable(func) for func in (check, pin_batch_proof, deliver))):
        raise _Denied("input")
    authority, authorize, actor, granted = _access(service, token, scope, binding)
    area = binding.area
    lock = binding.verify()

    def current():
        if check() is not True:
            raise _Denied("binding")
        return authorize(*authority.load())[1]

    with transfer._file_lock(lock, create=False):
        with _catalog_view(binding, rule, lock, actor, granted, current, scope) as view:
            catalog, proposals, originals, targets = view
            enabled = getattr(catalog, "manual_exceptions_enabled", None)
            if not callable(enabled) or enabled() is not True:
                raise _Denied("access")
            candidates = (originals[row.entry.key] for row in proposals if row.status != "blocked")
            matching = tuple(item for item in candidates if binding.exception_selection(item, rule) == selection)
            if len(matching) != 1:
                raise _Denied("access")
            original, = matching
            target = targets.get(original.entry.key)
            required = {binding.occurrence_grant(original), binding.exception_grant(original)}
            if target is not None:
                required.add(target[1])
            if not required <= current():
                raise _Denied("access")
            catalog.verify_snapshot()

        with service._lock, ExitStack() as lease:
            try:
                proof = lease.enter_context(pin_batch_proof(binding.owner, original))
            except PermissionError:
                raise _Denied("access") from None
            if (type(proof) is not BatchExceptionProof or type(proof.batch) is not BatchArchive
                    or not _hex(proof.approval_id, 32) or not _hex(proof.handle, 32) or not callable(proof.check)):
                raise _Denied("access")
            producer = service._binding(proof.handle)
            filing = producer.filing_grants
            source = proof.batch._source
            assignment = producer.assignment
            if (proof.batch._scan is not producer.scan
                    or str(proof.batch._journal) != str(area.journal)
                    or (source.key, str(source.path), source.revision)
                    != (assignment.key, str(assignment.source), assignment.revision)
                    or set(filing) != {"inspect", "copy"} or len(set(filing.values())) != 2):
                raise _Denied("access")
            transfer_grants = frozenset(filing.values())
            pinned = None
            denial = None

            def verify(decision):
                _, direct, effective = decision
                if (not required <= direct or not transfer_grants <= effective
                        or proof.check() is not True or binding.verify() != lock
                        or target is not None and binding.target_grant(target[0]) != target[1]):
                    raise _Denied("binding")

            def may_confirm(requester, actions, items):
                if (requester != actor or actions != ("read", "confirm_manual_exception") or items != (original,)):
                    return False
                if check() is not True:
                    raise _Denied("binding")
                verify(authorize(*authority.load()))
                return True

            def check_pinned():
                if check() is not True:
                    raise _Denied("binding")
                verify(authorize(*pinned))

            def before_commit():
                nonlocal pinned, denial
                # The Archive proof has made its last check before acquiring Authority.
                # Retain this pin until SQLite commits and the receipt is delivered.
                if pinned is None:
                    pinned = lease.enter_context(authority.pinned_with_clock())
                try:
                    check_pinned()
                except _Denied as error:
                    denial = error.cause
                    return False
                return True

            if check() is not True:
                raise _Denied("binding")
            verify(authorize(*authority.load()))
            try:
                with Catalog(area.database, area.root, authorize=may_confirm, read_only=confirm_only) as catalog:
                    receipt = catalog.confirm_manual_exception(
                        actor, proof.batch, proof.approval_id, key=original.entry.key, operation_id=operation_id,
                        before_commit=before_commit, confirm_only=confirm_only,
                    )
            except CatalogUnavailable:
                _check_scope(scope)
                raise _Denied(denial or "access") from None
            except CatalogError:
                _check_scope(scope)
                raise _Denied("receipt_unconfirmed") from None
            if pinned is None or not _hex(receipt, 32):
                raise _Denied("receipt_unconfirmed")
            check_pinned()
            return deliver({"operation": operation_id, "receipt": receipt, "status": "confirmed"})
