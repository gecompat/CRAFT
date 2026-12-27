"""Explicit, process-local pilot for an exact search with an optional follow-up."""

from collections import deque
from concurrent.futures import CancelledError, ThreadPoolExecutor
from dataclasses import dataclass
from hmac import digest as keyed_digest
from secrets import token_bytes
from threading import Lock
from time import monotonic
from uuid import uuid4

from craft_shared.governor import Governor
from craft_shared.request import RequestScope

from .service import digest, source


_MESSAGES = {
    "invalid": "Use a phrase of up to 1024 characters and a follow-up budget of up to 30 seconds.",
    "busy": "The search is already tracked or the pilot is full. Check your existing job or try again later.",
    "skipped": "No follow-up was started. Use the exact result or start a fresh search later.",
    "running": "The follow-up is running. Check again or cancel it.",
    "budget_elapsed": "The time budget elapsed. Wait for any model call already in progress to return.",
    "cancelling": "The follow-up is stopping. Wait for the current model call to finish.",
    "cancelled": "The follow-up was cancelled. Start a fresh search if needed.",
    "finished": "The follow-up attempt ended. Request its result to check current access and completeness.",
    "available": "A possible additional page passed access and integrity checks. Review its relevance.",
    "unavailable": "No verified result is available. Run a fresh search with your current session.",
    "failed": "The search could not finish. Use any still-available exact result or try a fresh search.",
    "timed_out": "The follow-up reached its time budget. Run a fresh search if needed.",
}


def _feedback(state, reference=None):
    return {"state": state, "message": _MESSAGES[state], "reference": reference}


def _job_feedback(job):
    state = job.state
    if state == "running" and monotonic() >= job.budget.deadline:
        state = "budget_elapsed"
    return _feedback(state, job.reference)


def _reference(page):
    return page["document"], page["revision"], page["page"], page["anchor"]


def _verified_pages(catalog, token, *references):
    with catalog.db.request(catalog.rights.store, token, action="open") as request:
        pages = [request.open(reference[3]) for reference in references]
        if tuple(map(_reference, pages)) != references:
            raise PermissionError()
    try:
        for page in pages:
            if digest(source(catalog.root, page["file"])) != page["revision"]:
                raise PermissionError()
    except (OSError, ValueError):
        raise PermissionError() from None
    return pages


class _Budget:
    def __init__(self, seconds):
        self.deadline = monotonic() + seconds
        self.scope = RequestScope()

    def remaining(self):
        self.scope.check()
        remaining = self.deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError()
        return remaining


@dataclass
class _Job:
    owner: str
    phrase_key: bytes
    reference: str
    state: str = "starting"
    first: tuple | None = None
    supplement: tuple | None = None
    budget: _Budget | None = None
    completed_at: float | None = None


class ProgressiveSearch:
    """Own a bounded pilot over a local catalog. Use as a context manager."""

    def __init__(self, catalog):
        if (catalog.db._connect is not None or catalog.rights.store._connect is not None
                or type(catalog.governor) is not Governor):
            raise ValueError("The search pilot requires a local in-memory catalog and Governor.")
        self._catalog = catalog
        self._lock = Lock()
        self._diagnostic_lock = Lock()
        self._jobs = {}
        self._phrase_secret = token_bytes(32)
        self._active = None
        self._closed = False
        self._worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="craft-followup")
        self._events = deque(maxlen=32)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        with self._lock:
            self._closed = True
            active = self._active
            if active:
                active.state = "cancelling"
        if active:
            active.budget.scope.cancel()
        self._worker.shutdown(wait=True)
        with self._lock:
            self._jobs.clear()
        with self._diagnostic_lock:
            self._events.clear()

    def diagnostics(self):
        """Safe, bounded events for the trusted owner of this Python object."""
        with self._diagnostic_lock:
            return tuple(event.copy() for event in self._events)

    def _record(self, operation, reference, category, cause, state):
        with self._diagnostic_lock:
            self._events.append({"component": "progressive_search", "operation": operation,
                                 "reference": reference, "category": category, "cause": cause,
                                 "message": _MESSAGES[state]})

    def _note(self, operation, reference, category, cause, state):
        try:
            self._record(operation, reference, category, cause, state)
        except Exception:
            # Keep diagnostics independent of access decisions and job completion.
            pass

    def _owner(self, token):
        if not isinstance(token, str):
            return None
        try:
            self._catalog.rights.session(token)
            return digest(token.encode("utf-8"))
        except (PermissionError, ValueError):
            return None

    def _job(self, owner, reference):
        self._expire_jobs()
        job = self._jobs.get(reference) if owner and isinstance(reference, str) else None
        return job if not self._closed and job and job.owner == owner and job.state != "starting" else None

    def _expire_jobs(self):
        now = monotonic()
        for job in list(self._jobs.values()):
            if job.completed_at is not None and now - job.completed_at >= 300:
                del self._jobs[job.reference]

    def start(self, token, phrase, *, followup=False, budget_seconds=5):
        """Set followup only for an explicit need for related evidence beyond the exact hit."""
        def declined(state, reference=None):
            return {"job": None, "exact": None, "followup": _feedback(state, reference)}

        if (not isinstance(phrase, str) or not phrase.strip() or len(phrase) > 1024
                or type(followup) is not bool or type(budget_seconds) not in (int, float)
                or not 0 < budget_seconds <= 30):
            return declined("invalid")
        phrase = phrase.strip()
        try:
            phrase_bytes = phrase.encode("utf-8")
            owner = self._owner(token)
        except UnicodeError:
            return declined("invalid")
        except Exception:
            reference = uuid4().hex
            self._note("start", reference, "failed", "Session check failed. Cause undetermined.", "failed")
            return declined("failed", reference)
        if owner is None:
            return declined("unavailable")

        with self._lock:
            if self._closed:
                return declined("unavailable")
            self._expire_jobs()
            phrase_key = keyed_digest(self._phrase_secret, phrase_bytes, "sha256")
            if any((job.owner, job.phrase_key) == (owner, phrase_key) for job in self._jobs.values()):
                return declined("busy")
            if len(self._jobs) >= 8:
                completed = [job for job in self._jobs.values() if job.completed_at is not None]
                if not completed:
                    return declined("busy")
                del self._jobs[min(completed, key=lambda job: job.completed_at).reference]
            job = _Job(owner, phrase_key, uuid4().hex)
            self._jobs[job.reference] = job

        try:
            hits = self._catalog.search(token, phrase, "exact")["hits"]
            if hits:
                job.first = _reference(hits[0])
                _verified_pages(self._catalog, token, job.first)
            initial = {_reference(hit) for hit in hits}
            with self._lock:
                if self._closed:
                    return declined("unavailable")
                if followup and job.first and self._active is None:
                    job.budget = _Budget(budget_seconds)
                    job.state = "running"
                    self._active = job
                    try:
                        self._worker.submit(self._run, job, token, phrase, initial)
                    except BaseException:
                        self._active = None
                        job.state = "starting"
                        raise
                else:
                    job.state = "skipped"
                    job.completed_at = monotonic()
                return {"job": job.reference, "exact": {"hits": hits[:1], "partial": False},
                        "followup": _job_feedback(job)}
        except (PermissionError, FileNotFoundError):
            self._note("start", job.reference, "unavailable", "Exact evidence unavailable.", "unavailable")
            return declined("unavailable")
        except Exception:
            self._note("start", job.reference, "failed", "Cause undetermined.", "failed")
            return declined("failed", job.reference)
        finally:
            with self._lock:
                if job.state == "starting":
                    self._jobs.pop(job.reference, None)

    def _run(self, job, token, phrase, initial):
        budget = job.budget
        state, category, cause = "failed", "failed", "Cause undetermined."
        supplement = None
        try:
            budget.remaining()
            _verified_pages(self._catalog, token, job.first)
            result = self._catalog._followup_search(token, phrase, budget)
            references = [_reference(hit) for hit in result["hits"]]
            state = "finished"
            if result["partial"]:
                category, cause = "partial", "A search profile for authorized evidence was unavailable."
            elif job.first in references:
                supplement = next((ref for ref in references if ref not in initial), None)
                category, cause = "completed", "Search completed."
            else:
                category, cause = "unavailable", "The first reference was absent from the follow-up."
        except CancelledError:
            state, category, cause = "cancelled", "cancelled", "Cancellation requested."
        except TimeoutError:
            state, category, cause = "timed_out", "timeout", "The follow-up exceeded its time budget."
        except (PermissionError, FileNotFoundError):
            state, category, cause = "finished", "unavailable", "A required check could not confirm access."
        except Exception:
            pass
        finally:
            budget.scope.close()
            with self._lock:
                if job.state == "cancelling":
                    state, category, cause = "cancelled", "cancelled", "Cancellation requested."
                    supplement = None
                feedback_state = "unavailable" if state == "finished" and not supplement else state
                if category != "completed":
                    self._note("followup", job.reference, category, cause, feedback_state)
                job.state, job.supplement = state, supplement
                job.completed_at = monotonic()
                self._active = None

    def _caller(self, operation, token):
        try:
            return self._owner(token), None
        except Exception:
            diagnostic = uuid4().hex
            self._note(operation, diagnostic, "failed", "Session check failed. Cause undetermined.", "failed")
            return None, _feedback("failed", diagnostic)

    def status(self, token, reference):
        owner, error = self._caller("status", token)
        with self._lock:
            job = self._job(owner, reference)
            return error or (_job_feedback(job) if job else _feedback("unavailable"))

    def cancel(self, token, reference):
        owner, error = self._caller("cancel", token)
        budget = None
        with self._lock:
            job = self._job(owner, reference)
            if not job:
                return error or _feedback("unavailable")
            if job.state == "running":
                job.state = "cancelling"
                budget = job.budget
            feedback = _job_feedback(job)
        if budget:
            budget.scope.cancel()
        return feedback

    def forget(self, token, reference):
        owner, error = self._caller("forget", token)
        with self._lock:
            job = self._job(owner, reference)
            if not job:
                return error or _feedback("unavailable")
            if job.state in {"starting", "running", "cancelling"}:
                return _job_feedback(job)
            del self._jobs[reference]
            return _feedback("unavailable")

    def result(self, token, reference):
        """Resolve both required pages in a new operation before delivering a supplement."""
        owner, error = self._caller("result", token)
        unavailable = {"followup": _feedback("unavailable"), "evidence": None}
        with self._lock:
            job = self._job(owner, reference)
            if not job:
                return {"followup": error, "evidence": None} if error else unavailable
            if job.state != "finished":
                return {"followup": _job_feedback(job), "evidence": None}
            if job.supplement is None:
                return unavailable
            first, supplement = job.first, job.supplement
        try:
            _, page = _verified_pages(self._catalog, token, first, supplement)
        except PermissionError:
            self._note("result", reference, "unavailable", "A required page could not be verified.", "unavailable")
            return unavailable
        except Exception:
            self._note("result", reference, "failed", "Cause undetermined.", "unavailable")
            return unavailable
        with self._lock:
            if self._job(owner, reference) is not job:
                return unavailable
            fields = ("document", "revision", "page", "anchor")
            return {"followup": _feedback("available", reference),
                    "evidence": {"first": dict(zip(fields, first)),
                                 "supplement": {key: page[key] for key in (*fields, "text")}}}
