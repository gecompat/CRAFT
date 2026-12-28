"""Trusted CRAFT registration of an already retained whole-PDF placement."""

from contextlib import nullcontext
from dataclasses import dataclass, replace
from pathlib import Path
import re

from craft_archive import transfer
from craft_archive.catalog import Catalog, CatalogError, Provenance
from craft_archive.diagnostics import ArchiveUnavailable as CatalogUnavailable

from .archive import _Denied
from .archive_filing import FilingAssignment, _filename, _hex
from .archive_inventory import CatalogPreviewBinding
from .authority import window
from .service import _fingerprint


def _classification(year, supplier):
    return (type(year) is str and re.fullmatch(r"[0-9]{4}", year) is not None
            and type(supplier) is str and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", supplier) is not None)


def _authority_binding(store):
    return (store._database, store._identity) if store._connect is not None else None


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
                or not _classification(self.year, self.supplier)):
            raise ValueError("Use independently confirmed whole-file provenance and classification.")

    def register_grant(self, binding):
        """Identify the separate direct registration right for this approved resource."""
        if type(binding) is not CatalogPreviewBinding or binding.owner[1] != self.assignment.owner:
            raise ValueError("Use the catalog binding for the approved filing owner.")
        origin = self.provenance
        resource = (self.assignment.binding(), self.operation, self.filename, origin.source,
                    origin.revision, origin.pages, self.year, self.supplier)
        return binding._grant("register-single-file", resource)


@dataclass(frozen=True, repr=False)
class FilingRuleBinding:
    """The trusted current saved rule and its independently assigned directories."""

    reference: str
    profile_sha256: str
    revision: int
    source: Path
    target: Path
    extension: str
    identities: tuple[tuple[int, int], tuple[int, int]]

    def __post_init__(self):
        if (not _hex(self.reference, 32) or not _hex(self.profile_sha256, 64)
                or type(self.revision) is not int or not 0 < self.revision < 2**63
                or any(not isinstance(path, Path) or not path.is_absolute() for path in (self.source, self.target))
                or type(self.extension) is not str or self.extension != ".pdf"
                or type(self.identities) is not tuple or len(self.identities) != 2 or self.identities[0] == self.identities[1]
                or any(type(pair) is not tuple or len(pair) != 2 or any(type(part) is not int for part in pair)
                       for pair in self.identities)):
            raise ValueError("Use the independently bound saved rule and directory identities.")

    @classmethod
    def bind(cls, reference, profile_sha256, revision, source, target, *, extension):
        """Observe the directories of an already resolved, trusted rule revision."""
        for path in (source, target):
            transfer._safe_path(path)
        return cls(reference, profile_sha256, revision, source, target, extension,
                   tuple(transfer._directory(path) for path in (source, target)))

    def verify(self, assignment):
        if (str(assignment.source.parent) != str(self.source) or str(assignment.destination) != str(self.target)
                or self != self.bind(self.reference, self.profile_sha256, self.revision, self.source, self.target,
                                     extension=self.extension)):
            raise _Denied("binding")


@dataclass(frozen=True, repr=False)
class FilingCatalogPolicy:
    """Independently approved, time-bounded access for one saved filing rule."""

    approval_sha256: str
    binding: CatalogPreviewBinding
    authority: tuple[str, str] | None
    rule: FilingRuleBinding
    year: str
    supplier: str
    valid_from: float
    valid_until: float

    def __post_init__(self):
        if (not _hex(self.approval_sha256, 64) or type(self.binding) is not CatalogPreviewBinding
                or type(self.rule) is not FilingRuleBinding or not _classification(self.year, self.supplier)
                or None in window(self.valid_from, self.valid_until)
                or (self.authority is not None and (type(self.authority) is not tuple or len(self.authority) != 2
                    or any(type(value) is not str or not value for value in self.authority)))):
            raise ValueError("Use an independently approved catalog policy.")

    def _grant(self, action):
        rule = self.rule
        resource = (self.approval_sha256, self.authority, rule.reference, rule.profile_sha256, rule.revision,
                    str(rule.source), str(rule.target), rule.extension, rule.identities, self.year, self.supplier,
                    self.valid_from, self.valid_until)
        return self.binding._grant(action, resource)

    def register_grant(self):
        """Identify the separate direct registration right for this rule."""
        return self._grant("register-filing-rule")

    def filing_grants(self):
        """Identify separate direct PDF review and copy rights for this rule."""
        return self._grant("read-filing-rule"), self._grant("write-filing-rule")

    def receipt_grant(self):
        """Identify the direct right to confirm an own completed operation only."""
        return self._grant("read-filing-receipt")


@dataclass(frozen=True)
class ScopedFilingReceipt:
    operation: str
    status: str = "confirmed"


@dataclass(frozen=True, repr=False)
class ScopedFilingProof:
    """Trusted, live whole-PDF evidence read under the existing assignment hold."""

    policy_sha256: str
    assignment: FilingAssignment
    rule: FilingRuleBinding
    source_stamp: tuple[int, ...]
    proof_sha256: str


def scoped_filing_proof(filing, policy, check_policy, read_proof):
    service, item = filing._service, filing._assignment
    binding = policy.binding
    if (binding.owner != (service._issuer, item.owner) or binding.area.journal != filing._journal
            or _authority_binding(service._authority) != policy.authority
            or (binding.area.root != item.destination and binding.area.root not in item.destination.parents)
            or check_policy(policy) is not True):
        raise _Denied("binding")
    binding.verify()
    proof = read_proof(item)
    if (type(proof) is not ScopedFilingProof or proof.policy_sha256 != policy.approval_sha256
            or type(proof.assignment) is not FilingAssignment or proof.assignment.binding() != item.binding()
            or type(proof.rule) is not FilingRuleBinding or proof.rule != policy.rule
            or not _hex(proof.proof_sha256, 64)):
        raise _Denied("binding")
    proof.rule.verify(item)
    if (type(proof.source_stamp) is not tuple or any(type(part) is not int for part in proof.source_stamp)
            or proof.source_stamp != transfer._single(item.source)):
        raise _Denied("source_revision")
    return proof.policy_sha256, proof.proof_sha256, proof.source_stamp


def register_placement(filing, token, scope, binding, approval, check_approval, *,
                       confirm_only, policy=None, check_policy=None):
    assignment = filing._assignment
    if (type(binding) is not CatalogPreviewBinding or type(approval) is not FilingCatalogApproval
            or type(confirm_only) is not bool or not callable(check_approval)
            or (filing._policy is not None and policy != filing._policy)
            or approval.assignment.binding() != assignment.binding()
            or binding.owner != (filing._service._issuer, assignment.owner)
            or binding.area.journal != filing._journal
            or (binding.area.root != assignment.destination and binding.area.root not in assignment.destination.parents)):
        raise _Denied("binding")
    actor = assignment.owner
    if policy is None:
        register = approval.register_grant(binding)
        validity = None
    else:
        authority = _authority_binding(filing._service._authority)
        if (authority != policy.authority or (policy.year, policy.supplier) != (approval.year, approval.supplier)):
            raise _Denied("binding")
        register = policy.register_grant()
        validity = (policy.valid_from, policy.valid_until)
    origin = approval.provenance
    occurrence = ["single-file-occurrence", binding.owner, assignment.reference, approval.operation,
                  origin.source, origin.revision]
    if policy is not None:
        # A receipt must refer to a row originally recorded under this policy.
        occurrence.append(policy.approval_sha256)
    key = _fingerprint(occurrence)
    lock = binding.verify()
    registered = False

    try:
        # The catalog lease is distinct from the existing producer/assignment lease.
        with transfer._file_lock(lock, create=False), filing._held(token, scope, write=True) as check:
            read_grants = ()

            def current():
                if binding.verify() != lock:
                    raise _Denied("binding")
                if policy is None:
                    if check_approval(approval) is not True:
                        raise _Denied("binding")
                else:
                    live_rule = check_approval(approval)
                    if (check_policy(policy) is not True or type(live_rule) is not FilingRuleBinding
                            or live_rule != policy.rule):
                        raise _Denied("binding")
                    live_rule.verify(assignment)
                return check(register, *read_grants, validity=validity)

            check(register, validity=validity)
            current()
            with filing._confirmed_in_lease(approval.operation, approval.filename, check) as proof:
                result, _ = proof
                placement = replace(result.placement, key=key)
                expected = Catalog._registration(placement, result.operation_id, origin, approval.year, approval.supplier)
                if confirm_only:
                    read = binding.occurrence_grant(expected) if policy is None else policy.receipt_grant()
                    read_grants = (read,)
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
