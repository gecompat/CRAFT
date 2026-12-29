"""Local Archive review bound to the CRAFT authority and exact source revisions."""

from collections import deque
from concurrent.futures import CancelledError
from contextlib import closing
from dataclasses import dataclass, field
from functools import wraps
from io import BytesIO
from pathlib import Path
import re
import stat
from threading import RLock
from uuid import uuid4

from craft_shared.request import RequestScope

from .authority import resolve_session
from .service import _stamp, digest, source


_ACTIONS = ("preview", "search", "ocr")
_BROKER = "archive-review"
_UNAVAILABLE_MESSAGE = "Archive request unavailable. Start a new request or ask your operator for help."
_CAUSES = {
    "authority": "The configured CRAFT authority could not be confirmed.",
    "session": "The CRAFT session could not be admitted.",
    "scope": "The application request is no longer active.",
    "access": "The current action grant was not present.",
    "binding": "The requested review binding was unavailable.",
    "revision": "The logical partition was no longer current.",
    "source": "The confirmed source could not be read.",
    "source_revision": "The source no longer matched its confirmed revision.",
    "sheet_review_unsupported": "The installed Archive package does not provide sheet review.",
    "input": "The operation input was invalid.",
    "job": "The OCR job could not be admitted.",
    "policy": "The authority revision changed during OCR.",
    "cancelled": "The request was cancelled.",
    "operation_binding": "The existing operation binding could not be matched.",
    "approval_expiry": "The current approval window is too short for completion.",
    "exclusive_control_unconfirmed": "The exclusive catalog area could not be confirmed.",
    "operation_store": "The private operation store could not be confirmed.",
    "receipt_unconfirmed": "The existing completion receipt could not be confirmed.",
    "catalog_set_unconfirmed": "The registered set did not match the confirmed batch.",
    "completed_transfer_unconfirmed": "The approved transfer evidence could not be confirmed.",
    "unknown": "The cause could not be determined.",
}


class _Denied(Exception):
    def __init__(self, cause):
        self.cause = cause


class ArchiveUnavailable(PermissionError):
    """Public outcome. The reference is independent of objects and failure categories."""

    def __init__(self, reference):
        super().__init__(_UNAVAILABLE_MESSAGE)
        self.reference = reference


class ArchiveRegistrationError(RuntimeError):
    """Safe outcome for an unconfirmed catalog registration."""

    def __init__(self, message, reference):
        super().__init__(message)
        self.reference = reference


@dataclass(frozen=True)
class ArchiveDiagnostic:
    reference: str
    component: str
    operation: str
    cause: str
    message: str
    category: str | None = None
    stage: str | None = None
    public_message: str | None = None


def _unavailable(method):
    @wraps(method)
    def call(self, *args, **kwargs):
        try:
            return method(self, *args, **kwargs)
        except CancelledError:
            stopped = CancelledError("Archive request cancelled.")
            stopped.reference = self._record(method.__name__, "cancelled", category="cancellation",
                                             public_message=str(stopped))
            raise stopped from None
        except (ArchiveUnavailable, ArchiveRegistrationError):
            raise
        except Exception as error:
            cause = error.cause if isinstance(error, _Denied) else "unknown"
            category = "unknown" if cause == "unknown" else "request"
            reference = self._record(method.__name__, cause, category=category, public_message=_UNAVAILABLE_MESSAGE)
            raise ArchiveUnavailable(reference) from None
    return call


def open_archive(authority, issuer, root, *, diagnostic_sink=None):
    """Return no adapter when the optional top-level package is absent."""
    try:
        return ArchiveService(authority, issuer, root, diagnostic_sink=diagnostic_sink)
    except ModuleNotFoundError as error:
        if error.name != "craft_archive":
            raise
        return None


def _check_scope(scope):
    if not isinstance(scope, RequestScope):
        raise _Denied("input")
    try:
        scope.check()
    except PermissionError:
        raise _Denied("scope") from None


@dataclass(repr=False)
class _Binding:
    assignment: object
    scan: object
    broker: str
    filing_grants: dict
    grants: dict = field(default_factory=dict)


@dataclass(frozen=True, repr=False)
class _Selection:
    binding: _Binding
    letter: str
    revision: int
    pages: tuple
    origins: tuple


@dataclass(frozen=True, repr=False)
class _OCR:
    selection: _Selection
    actor: str
    policy_revision: int
    broker: str


class ArchiveService:
    """In-process adapter. Setup and OCR workers are trusted application code."""

    def __init__(self, authority, issuer, root, *, diagnostic_sink=None):
        self._diagnostics = deque(maxlen=64)
        self._diagnostic_sink = diagnostic_sink
        self._lock = RLock()
        try:
            from craft_archive.intake import Assignment, Intake
            from craft_archive.permissions import Permissions
            from craft_archive.scans import ScanBatch
        except ModuleNotFoundError as error:
            if error.name == "craft_archive":
                raise
            raise ArchiveUnavailable(self._record("configure", "unknown")) from None
        except Exception:
            raise ArchiveUnavailable(self._record("configure", "unknown")) from None
        self._assignment, self._scan = Assignment, ScanBatch
        self._permissions, self._intake = Permissions, Intake
        self._configure(authority, issuer, root)

    @_unavailable
    def _configure(self, authority, issuer, root):
        if (not isinstance(issuer, str) or not re.fullmatch(r"[a-f0-9]{32}", issuer)
                or authority.load()[1].get("issuer") != issuer):
            raise _Denied("authority")
        self._root = Path(root).resolve(strict=True)
        if not self._root.is_dir():
            raise _Denied("input")
        self._authority, self._issuer = authority, issuer
        self._bindings, self._keys, self._pending = {}, {}, {}
        self._watched = {}

    def _record(self, operation, cause, *, category=None, stage=None, message=None, public_message=None):
        reference = uuid4().hex
        detail = message or _CAUSES[cause]
        event = ArchiveDiagnostic(reference, "archive", operation, cause, detail, category, stage,
                                  public_message or detail)
        try:
            with self._lock:
                self._diagnostics.append(event)
        except Exception:
            return None
        if self._diagnostic_sink is not None:
            try:
                self._diagnostic_sink(event)
            except Exception:
                # The local record remains available when the optional sink fails.
                pass
        return reference

    def diagnostic(self, reference):
        """Resolve a diagnostic in trusted operator code; never publish it to a reader."""
        with self._lock:
            return next((event for event in reversed(self._diagnostics) if event.reference == reference), None)

    def _grants(self, actions):
        return {action: f"archive-{uuid4().hex}" for action in actions}

    @_unavailable
    def bind(self, assignment, fronts, backs=(), *, reverse_backs=True, sheet_evidence=None):
        """Bind trusted producer metadata and retire any earlier binding for this job key."""
        if (type(assignment) is not self._assignment or not assignment.revision
                or assignment.source.parent != self._root):
            raise _Denied("input")
        broker = f"archive-{uuid4().hex}"
        sheet_options = {}
        if sheet_evidence is not None:
            if not hasattr(self._scan, "sheet_review"):
                raise _Denied("sheet_review_unsupported")
            sheet_options["sheet_evidence"] = sheet_evidence
        try:
            scan = self._scan(fronts, backs, reverse_backs=reverse_backs,
                              authorize=lambda actor, _letter, _revision, action:
                              actor == broker or (action == "ocr" and actor.startswith(broker + "-")),
                              **sheet_options)
        except ValueError:
            raise _Denied("input") from None
        for page in (*fronts, *backs):
            if page is not None and (page.source, page.revision) != (assignment.key, assignment.revision):
                raise _Denied("input")
        actions = ("inspect", "copy") if assignment.action == "copy" else ("inspect",)
        entry = _Binding(assignment, scan, broker, self._grants(actions))
        with self._lock:
            old = self._bindings.pop(self._keys.get(assignment.key), None)
            self._forget(old)
            handle = uuid4().hex
            self._keys[assignment.key] = handle
            self._bindings[handle] = entry
        return handle, entry.filing_grants.copy()

    @_unavailable
    def bind_watched(self, assignment):
        """Bind one trusted raw-input assignment and return its separate inspect label."""
        if (type(assignment) is not self._assignment or not assignment.revision
                or not re.fullmatch(r"[a-f0-9]{32}", assignment.key)
                or assignment.mode != "watched" or assignment.action != "inspect"
                or assignment.source.parent != self._root):
            raise _Denied("input")
        grant = self._grants(("inspect",))["inspect"]
        with self._lock:
            self._watched[assignment.key] = (assignment, grant, None)
        return grant

    @_unavailable
    def acknowledge_watched(self, token, reference, scope, *, journal, pin_completion, reconcile=False):
        """Acknowledge one exact completed watched input or recover the same receipt."""
        from .archive_watched import acknowledge

        return acknowledge(self, token, reference, scope, journal, pin_completion, reconcile)

    @_unavailable
    def review_sheets(self, token, handle, scope):
        """Return the Archive assessment to a trusted caller with whole-source inspection rights."""
        with self._lock:
            _, allowed, _ = self._decision(token, scope)
            entry = self._binding(handle)
            inspect = entry.filing_grants["inspect"]
            if inspect not in allowed:
                raise _Denied("access")
            self._data(entry)
            _, allowed, _ = self._decision(token, scope)
            if inspect not in allowed:
                raise _Denied("access")
            return getattr(entry.scan, "sheet_review", None)

    @_unavailable
    def assign(self, handle, letters, **review):
        """Apply a trusted complete partition and issue fresh labels for each action."""
        with self._lock:
            entry = self._binding(handle)
            try:
                revision = entry.scan.assign(letters, **review)
            except ValueError:
                raise _Denied("input") from None
            entry.grants = {letter: self._grants(_ACTIONS) for letter in letters}
            self._forget(entry)
            return revision, {letter: grants.copy() for letter, grants in entry.grants.items()}

    def _forget(self, entry):
        for job in [job for job, pending in self._pending.items() if pending.selection.binding is entry]:
            del self._pending[job]

    def _decision(self, token, scope):
        _check_scope(scope)
        _, state = self._authority.load()
        return self._resolve(state, token, self._authority.now())

    def _resolve(self, state, token, now):
        try:
            actor, allowed, issuer, revision = resolve_session(state, token, now)
        except PermissionError:
            raise _Denied("session") from None
        if issuer != self._issuer:
            raise _Denied("authority")
        return actor, allowed, revision

    def _binding(self, handle):
        if not isinstance(handle, str) or handle not in self._bindings:
            raise _Denied("binding")
        return self._bindings[handle]

    def _select(self, entry, letter, revision, action, actor, allowed):
        if type(revision) is not int:
            raise _Denied("input")
        if revision != entry.scan.revision:
            raise _Denied("revision")
        if not isinstance(letter, str) or letter not in entry.grants:
            raise _Denied("binding")
        if entry.grants[letter][action] not in allowed:
            raise _Denied("access")
        pages = entry.scan.view(actor, letter, revision, action)
        origins = entry.scan.origins(entry.broker, letter, revision)
        return _Selection(entry, letter, revision, pages, origins)

    def _current(self, handle, selected, scope):
        _check_scope(scope)
        if (self._bindings.get(handle) is not selected.binding
                or selected.binding.scan.revision != selected.revision):
            raise _Denied("revision")

    def _data(self, entry):
        try:
            info = entry.assignment.source.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise _Denied("source")
            data = source(self._root, entry.assignment.source.name, expected=_stamp(info))
        except (OSError, ValueError):
            raise _Denied("source") from None
        if digest(data) != entry.assignment.revision:
            raise _Denied("source_revision")
        return data

    def _pages(self, data, selected, scope, *, raster):
        import pypdfium2 as pdfium
        from craft_shared.documents import _PDF_LOCK

        result = []
        with _PDF_LOCK, closing(pdfium.PdfDocument(data)) as pdf:
            for page, origin in zip(selected.pages, selected.origins):
                _check_scope(scope)
                with closing(pdf[origin.number - 1]) as view:
                    if raster:
                        with closing(view.render(scale=1.5, rotation=page["rotation"])) as bitmap:
                            with closing(bitmap.to_pil()) as image, BytesIO() as buffer:
                                image.save(buffer, "PNG")
                                value = {"image": buffer.getvalue()}
                    else:
                        with closing(view.get_textpage()) as text:
                            value = {"text": text.get_text_bounded()}
                    result.append({**page, **value})
        return result

    @_unavailable
    def _deliver(self, handle, selected, scope):
        with self._lock:
            self._current(handle, selected, scope)
            self._data(selected.binding)
            self._current(handle, selected, scope)

    @_unavailable
    def read(self, token, handle, letter, revision, action, scope, *, query=None, before_send=None):
        """Read only one allowed logical letter. Search matches native text within it."""
        if action not in ("preview", "search") or (action == "search" and
                (not isinstance(query, str) or not query.strip())):
            raise _Denied("input")
        with self._lock:
            _, allowed, _ = self._decision(token, scope)
            entry = self._binding(handle)
            selected = self._select(entry, letter, revision, action, entry.broker, allowed)
        pages = self._pages(self._data(entry), selected, scope, raster=action == "preview")
        if action == "search":
            pages = [page for page in pages if query.strip().casefold() in page["text"].casefold()]
        def verify():
            self._deliver(handle, selected, scope)

        if before_send is not None:
            before_send(verify)
        verify()
        return {"revision": revision, "pages": pages}

    @_unavailable
    def begin_ocr(self, token, handle, letter, revision, scope):
        """Give a trusted local worker only selected page images and a one-shot job handle."""
        job = uuid4().hex
        with self._lock:
            actor, allowed, policy = self._decision(token, scope)
            entry = self._binding(handle)
            broker = f"{entry.broker}-{job}"
            selected = self._select(entry, letter, revision, "ocr", broker, allowed)
        try:
            pages = self._pages(self._data(entry), selected, scope, raster=True)
            with self._lock:
                self._deliver(handle, selected, scope)
                self._pending[job] = _OCR(selected, actor, policy, broker)
                return job, pages
        except BaseException:
            with self._lock:
                self._consume(entry, broker, letter, revision)
            raise

    def _consume(self, entry, broker, letter, revision):
        try:
            entry.scan.complete_ocr(broker, letter, revision)
        except PermissionError:
            pass

    @_unavailable
    def finish_ocr(self, token, handle, job, texts, scope, *, before_send=None):
        """Admit delivery independently. A completed, cancelled or stale job cannot replay."""
        with self._lock:
            actor, allowed, policy = self._decision(token, scope)
            if not isinstance(job, str) or job not in self._pending:
                raise _Denied("job")
            pending = self._pending[job]
            selected = pending.selection
            if pending.actor != actor or self._bindings.get(handle) is not selected.binding:
                raise _Denied("job")
            del self._pending[job]
            entry, letter, revision = selected.binding, selected.letter, selected.revision
            entry.scan.complete_ocr(pending.broker, letter, revision)
            if policy != pending.policy_revision:
                raise _Denied("policy")
            if entry.grants[letter]["ocr"] not in allowed:
                raise _Denied("access")
            if (type(texts) not in (tuple, list) or len(texts) != len(selected.pages)
                    or any(type(text) is not str for text in texts)):
                raise _Denied("input")

        def verify():
            self._deliver(handle, selected, scope)

        if before_send is not None:
            before_send(verify)
        verify()
        return {"revision": revision,
                "pages": [{**page, "text": text} for page, text in zip(selected.pages, texts)]}

    @_unavailable
    def cancel_ocr(self, job):
        """Drop a job from a trusted local worker without delivering anything."""
        with self._lock:
            pending = self._pending.pop(job, None)
            if pending:
                selected = pending.selection
                self._consume(selected.binding, pending.broker, selected.letter, selected.revision)

    @_unavailable
    def review_filing(self, token, handle, scope):
        """Check separate whole-file filing rights and return metadata only."""
        import pypdfium2 as pdfium
        from craft_shared.documents import _PDF_LOCK

        with self._lock:
            _, allowed, _ = self._decision(token, scope)
            entry = self._binding(handle)
            if set(entry.filing_grants) != {"inspect", "copy"} or not set(entry.filing_grants.values()) <= allowed:
                raise _Denied("access")
            item = entry.assignment
            data = self._data(entry)
            with _PDF_LOCK, closing(pdfium.PdfDocument(data)) as pdf:
                pages = tuple(range(1, len(pdf) + 1))
            with self._permissions() as permissions:
                # Intake checks the confirmed whole-file revision. The broker grants
                # are local process state, never accepted from the request.
                permissions.register(item, len(pages))
                permissions.set_file(_BROKER, item, "inspect", pages)
                receipt = self._intake(lambda key: item if key == item.key else None,
                                       permissions).observe(_BROKER, item.key)
                if receipt is None or not item.matches(receipt.assignment):
                    raise _Denied("source_revision")
            _check_scope(scope)
            return {"source_revision": item.revision}

    @_unavailable
    def register_batch_document(self, token, approval_id, scope, *, area, load_approval):
        """Internal pilot call. Area and approval lookup come from trusted application code."""
        from .archive_handoff import register_document

        return register_document(self, token, approval_id, scope, area, load_approval)

    @_unavailable
    def preview_inventory(self, token, scope, *, binding, rule, deliver, exception_actions=False,
                          pin_delivery=None, allowed_grants=None):
        """Deliver a read-only area preview to a trusted local application.

        The application binds the catalog and chooses the rule server-side.
        Delivery runs under the final authority and catalog pins. The delivery
        callback must not re-enter either store or start another archive action.
        A trusted pin_delivery(state, clock) may supply a synchronous context
        that holds an independent approval through delivery. It must leave the
        snapshot unchanged and use the provided clock without re-entering either
        store. On denial it raises PermissionError. Exit releases its lease.
        With that pin, a trusted caller may supply allowed_grants as a frozenset
        of the approved area, occurrence and target-observe labels. The service
        requires all three as current direct rights and limits the preview to
        them. The caller must pin the same approval that supplied those labels.
        """
        from .archive_inventory import preview_inventory

        return preview_inventory(self, token, scope, binding, rule, deliver,
                                 exception_actions=exception_actions, pin_delivery=pin_delivery,
                                 allowed_grants=allowed_grants)

    @_unavailable
    def confirm_inventory_exception(self, token, scope, *, binding, rule, selection, operation_id,
                                    check, pin_batch_proof, deliver, confirm_only=False):
        """Confirm one currently visible placement with a trusted existing Batch transfer proof.

        The proof provider holds the current producer approval through commit.
        For an existing transfer it can supply a ConfirmedBatchExceptionProof
        under the separate direct verification grant. CRAFT uses the named
        handle's scan and keeps the transfer verifier inside this operation.
        A BatchExceptionProof instead requires current filing-handle grants.
        Its lease check, profile checks and delivery do not re-enter the pinned
        Authority or catalog. Exceptions must already be enabled on the catalog.
        """
        from .archive_inventory import confirm_inventory_exception

        return confirm_inventory_exception(self, token, scope, binding, rule, selection, operation_id,
                                           check=check, pin_batch_proof=pin_batch_proof, deliver=deliver,
                                           confirm_only=confirm_only)

    @_unavailable
    def complete_batch(self, token, operation_id, documents, scope, *, area, operations,
                       pin_approvals, confirm_only):
        """Complete or confirm a bound batch from trusted local application code."""
        from .archive_completion import complete_batch

        return complete_batch(self, token, operation_id, documents, scope, area, operations,
                              pin_approvals, confirm_only)
