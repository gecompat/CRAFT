"""Trusted CRAFT registration of an already retained whole-PDF placement."""

from contextlib import nullcontext
from dataclasses import dataclass, replace
import re

from craft_archive import transfer
from craft_archive.catalog import Catalog, CatalogError, Provenance
from craft_archive.diagnostics import ArchiveUnavailable as CatalogUnavailable

from .archive import _Denied
from .archive_filing import FilingAssignment, _filename, _hex
from .archive_inventory import CatalogPreviewBinding
from .service import _fingerprint


@dataclass(frozen=True, repr=False)
class FilingCatalogApproval:
    """Independently confirmed provenance and classification from trusted setup."""

    assignment: FilingAssignment
    operation: str
    filename: str
    provenance: Provenance
    year: str
    supplier: str

    def __post_init__(self):
        origin = self.provenance
        if (type(self.assignment) is not FilingAssignment or not _hex(self.operation, 32)
                or not _filename(self.filename) or type(origin) is not Provenance
                or origin.revision != self.assignment.revision
                or any(page != index for index, page in enumerate(origin.pages, 1))
                or type(self.year) is not str or not re.fullmatch(r"[0-9]{4}", self.year)
                or type(self.supplier) is not str or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", self.supplier)):
            raise ValueError("Use independently confirmed whole-file provenance and classification.")

    def register_grant(self, binding):
        """Identify the separate direct registration right for this approved resource."""
        if type(binding) is not CatalogPreviewBinding or binding.owner[1] != self.assignment.owner:
            raise ValueError("Use the catalog binding for the approved filing owner.")
        origin = self.provenance
        resource = (self.assignment.binding(), self.operation, self.filename, origin.source,
                    origin.revision, origin.pages, self.year, self.supplier)
        return binding._grant("register-single-file", resource)


def register_placement(filing, token, scope, binding, approval, check_approval, *, confirm_only):
    assignment = filing._assignment
    if (type(binding) is not CatalogPreviewBinding or type(approval) is not FilingCatalogApproval
            or type(confirm_only) is not bool or not callable(check_approval)
            or approval.assignment.binding() != assignment.binding()
            or binding.owner != (filing._service._issuer, assignment.owner)
            or binding.area.journal != filing._journal
            or (binding.area.root != assignment.destination and binding.area.root not in assignment.destination.parents)):
        raise _Denied("binding")
    actor = assignment.owner
    register = approval.register_grant(binding)
    origin = approval.provenance
    key = _fingerprint(["single-file-occurrence", binding.owner, assignment.reference, approval.operation,
                        origin.source, origin.revision])
    lock = binding.verify()
    registered = False

    try:
        # The catalog lease is distinct from the existing producer/assignment lease.
        with transfer._file_lock(lock, create=False), filing._held(token, scope, write=True) as check:
            read_grants = ()

            def current():
                if binding.verify() != lock or check_approval(approval) is not True:
                    raise _Denied("binding")
                return check(register, *read_grants)

            check(register)
            current()
            with filing._confirmed_in_lease(approval.operation, approval.filename, check) as proof:
                result, _ = proof
                placement = replace(result.placement, key=key)
                expected = Catalog._registration(placement, result.operation_id, origin, approval.year, approval.supplier)
                if confirm_only:
                    read_grants = (binding.occurrence_grant(expected),)
                current()

                def authorize(requester, action, occurrences):
                    return (requester == actor and occurrences == (expected,)
                            and (action == ("register",) or (confirm_only and action == ("read",)))
                            and current())

                def before_commit():
                    try:
                        return current()
                    except _Denied:
                        return False

                area = binding.area
                with Catalog(area.database, area.root, authorize=authorize, read_only=confirm_only) as catalog:
                    entry = catalog.register_confirmed_archive(
                        actor, nullcontext(proof), key=key, provenance=origin, year=approval.year,
                        supplier=approval.supplier, before_commit=before_commit, confirm_only=confirm_only)
                    registered = not confirm_only
                    return entry
    except CatalogUnavailable:
        raise _Denied("access") from None
    except (CatalogError, OSError) as error:
        if not registered and not isinstance(error, CatalogError):
            raise
        raise filing._problem("register_placement", "receipt_unconfirmed",
                              "Catalog registration could not be confirmed. Verify the same operation before retrying.") from None
