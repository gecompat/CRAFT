"""Read-only, authority-bound ARC-23 proposals for one trusted local catalog."""

from dataclasses import dataclass
import json
import os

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

    def target_grant(self, destination):
        transfer._safe_path(destination)
        if self.area.root not in destination.parents:
            raise _Denied("binding")
        relative = destination.relative_to(self.area.root).as_posix()
        return self._grant("observe", (relative, transfer._directory(destination.parent)))


def preview_inventory(service, token, scope, binding, rule, deliver):
    if type(binding) is not CatalogPreviewBinding or type(rule) is not reclassify.Rule or not callable(deliver):
        raise _Denied("input")
    _check_scope(scope)
    authority = service._authority
    area = binding.area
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
        return actor, direct

    actor, granted = authorize(generation, snapshot)
    lock = binding.verify()
    try:
        acquire_read_only = transfer._read_only_file_lock
    except AttributeError:
        # Older optional Archive installations expose only the existing writer-compatible lock.
        area_lock = transfer._file_lock(lock, create=False)
    else:
        area_lock = acquire_read_only(lock)
    with area_lock:
        if binding.verify() != lock:
            raise _Denied("binding")

        def may_read(requester, actions, items):
            _check_scope(scope)
            return (requester == actor and actions == ("read",) and len(items) == 1
                    and binding.occurrence_grant(items[0]) in granted)

        with Catalog(area.database, area.root, authorize=may_read, read_only=True) as catalog:
            def confirm_area(requester, candidate, root):
                authorize(*authority.load())
                return (requester == actor and candidate is catalog and root == area.root
                        and binding.verify() == lock)

            targets = {}

            def may_preview(entries, requested, root):
                _, current = authorize(*authority.load())
                if requested is not rule or root != area.root:
                    raise _Denied("binding")
                for entry in entries:
                    destination = rule.target(root, entry)
                    try:
                        grant = binding.target_grant(destination)
                    except OSError:
                        continue
                    if grant in current:
                        targets[entry.key] = destination, grant
                return frozenset(targets)

            entries = catalog.inventory_area(actor, authorize_area=confirm_area)
            proposals = reclassify.preview(entries, rule, area.root, area.journal, authorize=may_preview)
            result = {"files": [
                {"current": row.entry.path.relative_to(area.root).as_posix(),
                 "proposed": row.destination.relative_to(area.root).as_posix(),
                 "status": row.status}
                for row in proposals
            ]}

            with authority.pinned_with_clock() as (version, state, clock):
                _, current = authorize(version, state, clock)
                if binding.verify() != lock:
                    raise _Denied("binding")
                catalog.verify_snapshot()
                if any(grant not in current or binding.target_grant(path) != grant
                       for path, grant in targets.values()):
                    raise _Denied("binding")
                authorize(version, state, clock)
                return deliver(result)
