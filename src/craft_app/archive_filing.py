"""Trusted CRAFT service for one explicitly approved whole-PDF filing."""

from concurrent.futures import CancelledError
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
import ntpath
from pathlib import Path, PureWindowsPath
import re
from threading import Lock
from typing import Callable
from uuid import uuid4

from .archive import ArchiveRegistrationError, _check_scope, _Denied, _unavailable
from .archive_completion import OperationStore, _hex
from .service import _fingerprint


def _filename(name):
    if (type(name) is not str or not re.fullmatch(r"[\w][\w .-]{0,95}\.pdf", name, re.IGNORECASE)
            or name[:-4].endswith((" ", "."))):
        return False
    reserved = getattr(ntpath, "isreserved", None)
    return not (reserved(name) if reserved else PureWindowsPath(name).is_reserved())


@dataclass(frozen=True, repr=False)
class FilingAssignment:
    """One already validated PDF revision and its server-selected destination."""

    reference: str
    owner: str
    source: Path
    revision: str
    destination: Path
    rule: str
    suggested_filename: str

    def binding(self):
        return [self.reference, self.owner, str(self.source), self.revision,
                str(self.destination), self.rule, self.suggested_filename]

    def grants(self, issuer):
        binding = _fingerprint(["single-pdf-filing", issuer, self.binding()])
        return f"archive-file-read-{binding}", f"archive-file-write-{binding}"


@dataclass(frozen=True)
class FilingReview:
    operation: str
    filename: str
    revision: str


@dataclass(frozen=True)
class FilingReceipt:
    operation: str
    filename: str
    source_retained: bool
    reason: str


@dataclass(frozen=True, repr=False)
class _FilingHold:
    check: Callable
    proof: tuple | None

    def __call__(self, *direct_grants, validity=None):
        return self.check(*direct_grants, validity=validity)


class SingleFileFiling:
    """Server-only adapter. Setup supplies a trusted, shared assignment pin.

    ``pin_assignment(reference)`` yields the current assignment and holds the
    rule/producer generation and exclusive cooperating destination control until
    exit. The pin must be shared across processes, cover all competing writers
    and perform no Authority I/O while held. All filings in the same
    destination area share one private transfer journal and one separate,
    initialized private operation store. Callers must preserve the reviewed
    operation ID and filename across a retry. Trusted setup validates that
    exact PDF revision before creating the assignment.

    An explicit filing policy uses stable direct rule grants. Trusted setup
    reads the current policy and per-file proof under the existing assignment
    and Authority pin. Neither callback may reacquire those holds.
    """

    def __init__(self, service, assignment, journal, operations, *, pin_assignment,
                 policy=None, check_policy=None, read_proof=None):
        if (type(assignment) is not FilingAssignment or not _hex(assignment.reference, 32)
                or not isinstance(assignment.owner, str) or not assignment.owner.strip()
                or not isinstance(assignment.source, Path) or assignment.source.suffix.lower() != ".pdf"
                or str(assignment.source.parent) != str(service._root)
                or not _hex(assignment.revision, 64) or not isinstance(assignment.destination, Path)
                or not assignment.destination.is_absolute() or not isinstance(journal, Path)
                or not journal.is_absolute() or not _filename(assignment.suggested_filename)
                or not isinstance(assignment.rule, str) or not assignment.rule.strip()
                or type(operations) is not OperationStore or not callable(pin_assignment)):
            raise ValueError("Use a confirmed local PDF filing assignment.")
        self._service = service
        self._assignment = assignment
        self._journal = journal
        self._operations = operations
        self._pin_assignment = pin_assignment
        if policy is None:
            if check_policy is not None or read_proof is not None:
                raise ValueError("A scoped filing needs its approved policy.")
            self._read, self._write = assignment.grants(service._issuer)
        else:
            from .archive_filing_catalog import FilingCatalogPolicy

            if type(policy) is not FilingCatalogPolicy or not callable(check_policy) or not callable(read_proof):
                raise ValueError("A scoped filing needs live policy and PDF proof checks.")
            self._read, self._write = policy.filing_grants()
        self._policy = policy
        self._check_policy = check_policy
        self._read_proof = read_proof
        self._preview = None
        self._lock = Lock()

    def _record(self, *args, **kwargs):
        return self._service._record(*args, **kwargs)

    def _problem(self, operation, cause, message):
        reference = self._record(operation, cause, category="verification", stage="single_file",
                                 message=message, public_message=message)
        return ArchiveRegistrationError(message, reference)

    @contextmanager
    def _held(self, token, scope, *, write):
        _check_scope(scope)
        # Acquire in the established assignment/area -> authority order.
        with self._pin_assignment(self._assignment.reference) as assignment:
            if type(assignment) is not FilingAssignment or assignment.binding() != self._assignment.binding():
                raise _Denied("binding")
            service = self._service
            with service._authority.pinned_with_clock() as (_, state, clock):
                policy = self._policy
                proof = None

                def check(*direct_grants, validity=None):
                    _check_scope(scope)
                    if proof is not None and self._scoped_proof() != proof:
                        raise _Denied("binding")
                    if policy is not None:
                        direct_grants += (self._read, self._write) if write else (self._read,)
                    now = clock()
                    actor, allowed, _ = service._resolve(state, token, now)
                    if actor != assignment.owner or self._read not in allowed or (write and self._write not in allowed):
                        raise _Denied("access")
                    if ((validity is not None and not validity[0] <= now < validity[1])
                            or (policy is not None and not policy.valid_from <= now < policy.valid_until)):
                        raise _Denied("approval_expiry")
                    if direct_grants and not set(direct_grants) <= allowed.intersection(state["grants"].get(actor, ())):
                        raise _Denied("access")
                    return True

                check()
                if policy is not None:
                    proof = self._scoped_proof()
                    check()
                yield _FilingHold(check, proof)

    def _scoped_proof(self):
        from .archive_filing_catalog import scoped_filing_proof

        return scoped_filing_proof(self, self._policy, self._check_policy, self._read_proof)

    def _destination(self, name):
        from craft_archive.transfer import _directory

        directory = self._assignment.destination
        if _directory(directory) == _directory(self._assignment.source.parent):
            raise _Denied("binding")
        return directory / name

    def _check_name(self, destination, operation, *, resuming=False):
        # A retry may verify its exact destination through the Archive journal.
        folded = destination.name.casefold()
        for entry in destination.parent.iterdir():
            if entry.name.casefold() == folded and (not resuming or entry.name != destination.name):
                next_step = "Reconcile the original operation before filing again." if resuming else "Choose another name."
                raise self._problem(operation, "binding", f"The archive filename is already in use. {next_step}")

    @_unavailable
    def preview(self, token, scope, *, filename=None):
        """Review a proposed filename using only the assignment's read grant."""
        from craft_archive import transfer

        with self._held(token, scope, write=False) as check:
            item = self._assignment
            name = item.suggested_filename if filename is None else filename
            if not _filename(name):
                raise self._problem("preview", "input", "Choose a valid PDF filename without a directory path.")
            destination = self._destination(name)
            self._check_name(destination, "preview")
            plan = transfer.plan_copy(item.source, destination, self._journal, authorize=check, integrity=check)
            if plan.revision != item.revision:
                raise _Denied("source_revision")
            check()
            review = FilingReview(uuid4().hex, name, item.revision)
            with self._lock:
                self._preview = review, plan.operation_id, check.proof
            return review

    @_unavailable
    def confirm(self, token, operation, scope):
        """Confirm the exact last review. The retained operation can be resumed."""
        with self._held(token, scope, write=True) as check, self._lock:
            if not _hex(operation, 32) or self._preview is None or self._preview[0].operation != operation:
                raise _Denied("operation_binding")
            review, expected, proof = self._preview
            if proof != check.proof:
                raise _Denied("binding")
            result = self._file(operation, review.filename, check, expected=expected)
            self._preview = None
            return result

    @_unavailable
    def resume(self, token, operation, filename, scope):
        """Reconcile the same confirmed operation with current read and write grants."""
        with self._held(token, scope, write=True) as check:
            if not _hex(operation, 32) or not _filename(filename):
                raise _Denied("input")
            return self._file(operation, filename, check)

    @contextmanager
    def confirmed_placement(self, token, operation, filename, scope):
        """Hold an existing filing result and its recheck for a trusted caller.

        Use the same operation and reviewed name as the original confirmation.
        No copy is started or recovered. Recheck inside the held context at the
        dependent commit boundary, without acquiring the same Authority again.
        """
        with ExitStack() as lease:
            yield self._open_confirmed_placement(lease, token, operation, filename, scope)

    @_unavailable
    def register_placement(self, token, scope, *, binding, approval, check_approval, confirm_only=False):
        """Register or confirm one catalog occurrence using trusted server-side evidence."""
        from .archive_filing_catalog import register_placement

        return register_placement(self, token, scope, binding, approval, check_approval, confirm_only=confirm_only)

    @_unavailable
    def register_scoped_placement(self, token, scope, *, policy, approval, check_policy, verify_approval,
                                  confirm_only=False):
        """Register or confirm an own filing under one independently approved rule policy."""
        from .archive_filing_catalog import FilingCatalogPolicy, ScopedFilingReceipt, register_placement

        if type(policy) is not FilingCatalogPolicy or not callable(check_policy):
            raise _Denied("binding")
        register_placement(self, token, scope, policy.binding, approval, verify_approval,
                           confirm_only=confirm_only, policy=policy, check_policy=check_policy)
        return ScopedFilingReceipt(approval.operation)

    @_unavailable
    def _open_confirmed_placement(self, lease, token, operation, filename, scope):
        if not _hex(operation, 32) or not _filename(filename):
            raise _Denied("input")
        check = lease.enter_context(self._held(token, scope, write=True))
        return lease.enter_context(self._confirmed_in_lease(operation, filename, check))

    @contextmanager
    def _confirmed_in_lease(self, operation, filename, check):
        with ExitStack() as lease:
            try:
                intake, approved = self._prepare_filing(operation, filename, check)
                result, verify = lease.enter_context(intake.confirmed_archive(self._assignment.owner, operation))
            except (CancelledError, _Denied):
                raise
            except Exception:
                raise _Denied("completed_transfer_unconfirmed") from None
            if not self._matches_placement(result, approved):
                raise _Denied("completed_transfer_unconfirmed")
            yield result, lambda: self._verify_confirmed_placement(verify)

    @_unavailable
    def _verify_confirmed_placement(self, verify):
        try:
            if verify() is True:
                return True
        except (CancelledError, _Denied):
            raise
        except Exception:
            raise _Denied("completed_transfer_unconfirmed") from None
        raise _Denied("completed_transfer_unconfirmed")

    def _prepare_filing(self, operation, filename, check, *, expected=None):
        from craft_archive.intake import Assignment, Intake

        item = self._assignment
        destination = self._destination(filename)
        resuming = expected is None
        self._check_name(destination, "resume" if resuming else "confirm", resuming=resuming)
        assignment = Assignment(item.reference, item.source, item.rule, item.revision,
                                action="archive", targets=(destination,), keep_source=True)
        approved = None

        def authorize(actor, candidate, actions):
            return (actor == item.owner and assignment.matches(candidate)
                    and actions in (("inspect",), ("inspect", "copy")) and check())

        intake = Intake(lambda key: assignment if key == item.reference and check() else None, authorize,
                        approved_archive=lambda actor, identifier: approved
                        if actor == item.owner and identifier == operation else None)
        observed = intake.observe(item.owner, item.reference)
        planned = intake.prepare(item.owner, observed, self._journal)
        transfer_id = planned.transfer.operation_id
        if expected is not None and transfer_id != expected:
            raise _Denied("source_revision")
        # A physical Archive transfer has one owner even if the request stops
        # before the destination is published and another review names it.
        reservation = _fingerprint(["single-pdf-filing-transfer", transfer_id])[:32]
        selected = ["single-pdf-filing", self._service._issuer, item.binding(), operation, filename, transfer_id]
        if check.proof is not None:
            selected.append(check.proof)
        binding = _fingerprint(selected)
        approved = replace(planned, approval_id=operation)
        check()
        self._operations._bind(reservation, binding, confirm_only=resuming)
        return intake, approved

    def _file(self, operation, filename, check, *, expected=None):
        intake, approved = self._prepare_filing(operation, filename, check, expected=expected)
        try:
            result = intake.resume_archive(self._assignment.owner, operation)
            check()
        except (CancelledError, _Denied):
            raise
        except Exception:
            raise self._unconfirmed() from None
        if not self._matches_placement(result, approved):
            raise self._unconfirmed()
        return FilingReceipt(operation, filename, True, result.reason)

    def _matches_placement(self, result, approved):
        item, plan = self._assignment, approved.transfer
        placement = result.placement
        return (result.status == "retained" and result.reason == "requested_retention"
                and result.operation_id == plan.operation_id and placement is not None
                and placement.key == item.reference and placement.rule == item.rule
                and str(placement.path) == str(plan.destination) and placement.revision == item.revision)

    def _unconfirmed(self):
        return self._problem("file", "receipt_unconfirmed",
                             "The archive copy could not be confirmed. Resume the same operation before filing again.")
