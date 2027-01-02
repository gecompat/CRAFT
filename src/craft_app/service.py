"""Local pilot: a versioned evidence catalog with a separate rights authority."""
import base64
from collections import Counter
from dataclasses import dataclass, field
from contextlib import closing, contextmanager
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import secrets
from functools import wraps
from contextvars import ContextVar
from collections import deque
import time
import uuid

import numpy as np
from craft_shared.documents import extract_pdf, virtual_chunks
from craft_shared.governor import Governor
from craft_shared.policy import Route, Limits, Policy, Step
from craft_shared.request import RequestScope
from .authority import (
    SessionPolicy, bind_portal_mfa, identifier, identifiers, require_active_actor, resolve_session, session_window, window,
)
from .search import PROFILES, SearchSource, TopicPriority, definition_topic
from .store import dump_snapshot, read_snapshot


_request = ContextVar("request", default="")
_binding = ContextVar("binding")


@contextmanager
def _measure(catalog, operation, scope):
    """Keep process-local, content-free request summaries, including failures."""
    request = uuid.uuid4().hex
    marker = _request.set(request)
    start = time.monotonic()
    outcome = "failed"
    try:
        with scope:
            active = _binding.set(scope)
            try:
                yield
                scope.check()
            finally:
                _binding.reset(active)
        outcome = "completed"
    finally:
        try:
            attempts = [a for a in catalog.governor.history if a.attempt_id.startswith(request + "/")]
            catalog.usage.append({"request": request, "operation": operation,
                                  "seconds": time.monotonic()-start, "outcome": outcome,
                                  "tokens": None, "cost": None,
                                  "calls": [vars(a).copy() for a in attempts]})
        except Exception:
            pass
        finally:
            _request.reset(marker)


def measured(method):
    @wraps(method)
    def call(self, *args, **kwargs):
        with _measure(self, method.__name__, RequestScope()):
            return method(self, *args, **kwargs)
    return call


def admitted(method):
    """Keep admission until a multi-stage catalog operation finishes."""
    @wraps(method)
    def call(self, *args, **kwargs):
        with self.db._traffic():
            return method(self, *args, **kwargs)
    return call


def digest(data):
    return sha256(data).hexdigest()


def _source_path(root, name):
    if not name or Path(name).name != name or any(x in name for x in ("/", "\\", ":", "\0")):
        raise ValueError("Invalid source reference")
    path = root / name
    if path.is_symlink() or path.resolve().parent != root or not path.is_file():
        raise ValueError("Unavailable source")
    return path


def _stamp(info):
    # Windows path and handle APIs can disagree on the meaning of ctime.
    change = getattr(info, "st_birthtime_ns", None) if os.name == "nt" else info.st_ctime_ns
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, change


def source(root, name, *, expected=None):
    path = _source_path(root, name)
    with path.open("rb") as stream:
        if expected is not None and _stamp(os.fstat(stream.fileno())) != expected:
            raise PermissionError("Changed source")
        data = stream.read()
        if expected is not None and (_stamp(os.fstat(stream.fileno())) != expected
                                     or _stamp(path.stat()) != expected):
            raise PermissionError("Changed source")
        return data


def similarity(question, passage):
    if question["profile"] != passage["profile"] or question["profile"] not in PROFILES.values():
        raise ValueError("Incompatible embeddings")
    a, b = np.asarray(question["vector"]), np.asarray(passage["vector"])
    if a.shape != (384,) or b.shape != a.shape or not np.isfinite([a, b]).all():
        raise ValueError("Invalid vector")
    return float(a @ b)


def _fingerprint(package):
    return digest(json.dumps(package, sort_keys=True, allow_nan=False,
                             separators=(",", ":"), ensure_ascii=False).encode())


def _factor_required(state):
    """Keep the restriction even when recovery deliberately omits credentials."""
    actors = identifiers(state.get("factor_required", []))
    actors.update(identifier(actor) for actor, account in state.get("local_accounts", {}).items()
                  if "activation_factor" in account)
    actors.update(identifier(record["actor"]) for record in state.get("first_activations", {}).values()
                  if record["status"] == "activated")
    return actors


def _authority(state):
    """Only durable authorization decisions. Sessions are never restored."""
    if (not state.get("issuer") or not state.get("grants")
            or type(state.get("revision")) is not int or state["revision"] < 1):
        raise PermissionError("Unconfirmed authority")
    rights = {name: state[name] for name in ("issuer", "revision", "grants", "retired")}
    for name in ("memberships", "groups", "denied", "validity", "blocked_actors"):
        if name in state:
            rights[name] = state[name]
    required = _factor_required(state)
    if required:
        rights["factor_required"] = sorted(required)
    return rights


@dataclass(frozen=True)
class RecoveryControl:
    """The latest receipt must come from the operator, outside the backup."""
    directory: Path
    key: bytes = field(repr=False)
    receipt: str

    def read(self):
        record = read_snapshot(self.directory, self.key)
        if (record.get("format") != "recovery-1" or not self.receipt
                or not secrets.compare_digest(_fingerprint(record), self.receipt)):
            raise PermissionError("Unconfirmed recovery record")
        return record


class Rights:
    """A trusted local operator grants explicit source access to short-lived sessions."""

    def __init__(self, store):
        self.store = store

    def change(self, actor, documents):
        """Replace direct grants only. Restrictions and memberships are independent."""
        identifier(actor)
        version, state = self.store.load()
        self._set_grants(version, state, actor, documents)
        return self.store.commit(version, state)

    @staticmethod
    def _set_grants(version, state, actor, documents):
        if not version:
            state.update(issuer=uuid.uuid4().hex, revision=0, retired=[])
        if not state.get("issuer"):
            raise PermissionError("Reconcile legacy authority before use")
        state["revision"] += 1
        state.setdefault("grants", {})[actor] = sorted(identifiers(documents))
        if set(state["grants"][actor]).intersection(state["retired"]):
            raise PermissionError("Retired document identifier")

    def group(self, name, documents):
        """Replace one group's document grants without changing its members."""
        version, state = self.store.load()
        _authority(state)
        labels = identifiers(documents)
        if labels.intersection(state["retired"]):
            raise PermissionError("Retired document identifier")
        state.setdefault("groups", {})[identifier(name)] = sorted(labels)
        state["revision"] += 1
        return self.store.commit(version, state)

    def policy(self, actor, *, groups=(), denied=(), valid_from=None, valid_until=None):
        """Replace a reader's memberships, absolute denials and overall access window."""
        version, state = self.store.load()
        _authority(state)
        names = identifiers(groups)
        if identifier(actor) not in state["grants"] or not names <= state.get("groups", {}).keys():
            raise ValueError("Unknown reader or group")
        state.setdefault("memberships", {})[actor] = sorted(names)
        state.setdefault("denied", {})[actor] = sorted(identifiers(denied))
        state.setdefault("validity", {})[actor] = window(valid_from, valid_until)
        state["revision"] += 1
        return self.store.commit(version, state)

    def retire(self, label):
        version, state = self.store.load()
        if label in state["retired"]:
            return
        state["retired"].append(label)
        state["revision"] += 1
        for grants in (state["grants"], state.get("groups", {})):
            for labels in grants.values():
                if label in labels:
                    labels.remove(label)
        self.store.commit(version, state)

    def recover(self, control: RecoveryControl):
        """Bootstrap an empty authority from an independently confirmed record."""
        if self.store.load() != (0, {}):
            raise ValueError("Authority must be empty")
        return self.store.commit(0, _authority(control.read()["rights"]))

    def issue(self, actor, *, session_policy=None):
        """Issue a ticket using a policy selected by the trusted caller."""
        version, state = self.store.load()
        token = self._issue_session(state, actor, session_policy=session_policy)
        self.store.commit(version, state)
        return token

    def _issue_session(self, state, actor, *, verified_factor=None, session_policy=None, verified_portal_mfa=None):
        if session_policy is not None and type(session_policy) is not SessionPolicy:
            raise ValueError("Invalid session policy")
        if identifier(actor) not in state.get("grants", {}):
            raise PermissionError()
        require_active_actor(state, actor)
        # Only a trusted sign-in adapter may supply a freshly verified factor.
        # Advance its event counter in the same CAS as the new session.
        account = state.get("local_accounts", {}).get(actor, {})
        if actor in _factor_required(state) or verified_factor is not None:
            factor = account.get("activation_factor")
            if (type(factor) is not dict or type(verified_factor) is not tuple
                    or len(verified_factor) != 2 or type(verified_factor[0]) is not str
                    or verified_factor[0] != factor.get("id")
                    or type(verified_factor[1]) is not int or type(factor.get("last_event")) is not int
                    or not 0 <= factor["last_event"] < verified_factor[1] < 2**63):
                raise PermissionError("Local sign-in denied")
        token = secrets.token_urlsafe(32)
        now = self.store.now()
        ticket = {"actor": actor, "start": now, "last": now}
        if session_policy is not None:
            session_policy._write(ticket)
        if verified_portal_mfa is not None:
            bind_portal_mfa(state, ticket, verified_portal_mfa, activation_factor=verified_factor)
        if verified_factor is not None:
            factor["last_event"] = verified_factor[1]
        state.setdefault("sessions", {})[digest(token.encode())] = ticket
        return token

    @staticmethod
    def _end_session(state, ticket):
        session = state.get("sessions", {}).pop(ticket, None)
        if session is None:
            return False
        account = state.get("local_accounts", {}).get(session["actor"])
        if account is not None and "os_anchor" in account:
            account["automatic"] = False
        return True

    def sign_out(self, token: str) -> bool:
        """Remove one session record. Return whether this call removed it."""
        if type(token) is not str or not token:
            return False
        try:
            ticket = digest(token.encode())
        except UnicodeEncodeError:
            return False

        for _ in range(5):
            version, state = self.store.load()
            if not self._end_session(state, ticket):
                return False
            try:
                self.store.commit(version, state)
            except RuntimeError:
                continue
            return True
        raise RuntimeError("Could not confirm session removal")

    def check(self, token, *, touch=False):
        return self.session(token, touch=touch)[1]

    def session(self, token, *, touch=False):
        """Bind actor and effective scope to the same live authority snapshot."""
        for _ in range(5):
            version, state = self.store.load()
            now = self.store.now()
            result = resolve_session(state, token, now)
            session = state["sessions"][digest(token.encode())]
            if touch and now - session["last"] > 1:
                end = min(session_window(session))
                session["last"] = now
                try:
                    self.store.commit(version, state, valid_during=(now, end))
                except RuntimeError:
                    continue
            return result
        raise PermissionError()


class Catalog:
    """One bounded pilot collection. The operator owns indexing and recovery."""

    def __init__(self, store, rights, root, model=None, governor=None):
        self.db = store
        self.rights = rights
        self.root = Path(root).resolve(strict=True)
        self.model = model
        self.governor = governor or Governor(capacity=1)
        self.available = set(PROFILES) if model else set()
        self.allowed_profiles = set(PROFILES)
        self.stats = Counter()
        self._ocr = {}
        self.usage = deque(maxlen=256)
        local = Route("local-cpu", "multilingual-e5-small")
        self.policy = Policy({name: Step(local, 512) for name in ("index", "query", "rerank")})
        self.limits = (Limits(frozenset({local}), 512),)
        self.checkpoint = lambda step: None

    def _authorize_route(self, name):
        selection = self.policy.resolve(name, *self.limits)
        if (selection.route != Route("local-cpu", "multilingual-e5-small")
                or selection.max_tokens < 512):
            raise PermissionError("No compatible local route")

    def preview(self, target):
        if target not in PROFILES:
            raise ValueError("Unknown profile")
        _, state = self.db.load()
        return {"target": target, "previous": state.get("default", "A"),
                "affected": sorted(state.get("items", {})),
                "unavailable": sorted(set(PROFILES) - (self.available & self.allowed_profiles))}

    def switch(self, target):
        if not self.model or target not in self.available & self.allowed_profiles or target not in PROFILES:
            raise ValueError("No compatible model")
        generation, state = self.db.load()
        state["default"] = target
        self.checkpoint("switch")
        self.db.commit(generation, state)

    def _model_guard(self, profile):
        return _binding.get().guard(lambda: profile in self.available & self.allowed_profiles)

    @contextmanager
    def _model_slot(self, profile, kind, budget=None):
        timeout = budget.remaining() if budget else 60
        with self.governor.slot(_request.get() + "/" + uuid.uuid4().hex,
                                kind=kind, allowed=self._model_guard(profile), timeout=timeout) as lease:
            lease.check()
            if budget:
                budget.remaining()
            yield lease
            lease.check()
            if budget:
                budget.remaining()

    def _encode(self, text, profile, query, *, kind=None, budget=None):
        if profile not in self.available & self.allowed_profiles or not self.model:
            raise ValueError("Profile unavailable")
        with self._model_slot(profile, kind or ("interactive" if query else "background"), budget) as lease:
            self._authorize_route("query" if query else "index")
            start = time.monotonic()
            vector = self.model.encode([text], profile, query=query)[0]
            lease.record(model_seconds=time.monotonic()-start, cache_hit=False)
            self.stats["queries" if query else "passages"] += 1
        return {"vector": vector, "profile": PROFILES[profile]}

    def _admit_input(self, label, guard, *, name=None):
        # Inspect metadata only until the operator admits this independent job.
        generation, previous = self.db.candidate(label)
        if name is None:
            name = previous
        if not name:
            raise PermissionError()
        stamp = _stamp(_source_path(self.root, name).stat())
        if guard() is not True:
            raise PermissionError()
        version, state = self.db.load()
        if version != generation or label in state.get("deleted", []):
            raise PermissionError("Unavailable generation")
        data = source(self.root, name, expected=stamp)
        if self.db.candidate(label)[0] != version:
            raise PermissionError("Changed generation")
        return version, state, data, stamp

    @measured
    def ingest(self, label, name, *, pipeline="v1", guard=lambda: True):
        """Keep unfinished page results separate from the published collection."""
        if not name:
            raise ValueError("Invalid source reference")
        version, state, data, stamp = self._admit_input(label, guard, name=name)
        revision = digest(data)
        old = state.setdefault("items", {}).get(label)
        if old and (revision, pipeline, name) == (old["revision"], old["pipeline"], old["file"]) and old["online"]:
            return revision
        profile = state.get("default", "A")
        if profile not in self.available & self.allowed_profiles:
            raise ValueError("Embedding required")
        pages = extract_pdf(data, self._ocr.setdefault(label, {}))
        self.stats["ocr"] += sum(p["method"] == "ocr" and not p["cache_hit"] for p in pages)
        chunks = virtual_chunks(pages)
        if not chunks or len(chunks) != len(pages):
            raise ValueError("Incomplete document")
        working = state.setdefault("pending", {})
        key = digest(json.dumps([label, name, revision, pipeline, PROFILES[profile]]).encode())
        progress = working.get(label, {})
        if progress.get("key") != key:
            progress = working[label] = {"key": key, "vectors": {}}
        cache = progress["vectors"]
        if old and old["pipeline"] == pipeline and old["profile"] == profile:
            cache.update({p["digest"]: p["embedding"] for p in old["pages"]})
        for chunk in chunks:
            _binding.get().check()
            if chunk["digest"] not in cache:
                cache[chunk["digest"]] = self._encode(chunk["text"], profile, False)
                version = self.db.commit(version, state)
            chunk["embedding"] = cache[chunk["digest"]]
            chunk["anchor"] = digest(json.dumps(
                [label, revision, pipeline, profile, chunk["anchor"]]).encode())
            self.checkpoint("page")
        if (profile not in self.available & self.allowed_profiles
                or digest(source(self.root, name, expected=stamp)) != revision):
            raise PermissionError()
        state["items"][label] = {"revision": revision, "file": name, "profile": profile,
                                 "pages": chunks, "pipeline": pipeline, "online": True}
        del working[label]
        self.db.commit(version, state)
        return revision

    @measured
    def rebuild(self, label, profile, *, guard):
        """Publish a new profile only after all stored inputs were processed."""
        generation, state, data, stamp = self._admit_input(label, guard)
        item = state["items"][label]
        if not item["online"] or profile not in PROFILES or digest(data) != item["revision"]:
            raise PermissionError()
        for page in item["pages"]:
            page["embedding"] = self._encode(page["text"], profile, False)
            self.checkpoint("rebuild")
        if (profile not in self.available & self.allowed_profiles
                or digest(source(self.root, item["file"], expected=stamp)) != item["revision"]):
            raise PermissionError()
        item["profile"] = profile
        self.db.commit(generation, state)

    def check_sources(self):
        version, state = self.db.load()
        for item in state.get("items", {}).values():
            try:
                item["online"] = digest(source(self.root, item["file"])) == item["revision"]
            except (ValueError, OSError):
                item["online"] = False
        self.db.commit(version, state)

    @measured
    @admitted
    def search(self, token, query, mode="hybrid", *, touch_activity=True,
               required_source: SearchSource | None = None):
        if required_source is not None and touch_activity is not False:
            raise ValueError("Confirm activity separately for a source-bound search")
        return self._search(token, query, mode, kind="interactive", touch_activity=touch_activity,
                            required_source=required_source)

    def _followup_search(self, token, query, budget):
        with _measure(self, "search_followup", budget.scope), self.db._traffic():
            budget.remaining()
            return self._search(token, query, "hybrid", kind="background", budget=budget)

    def _search(self, token, query, mode, *, kind, budget=None, touch_activity=True, required_source=None):
        if mode not in ("exact", "semantic", "hybrid") or not query.strip() or len(query) > 1024:
            raise ValueError("Invalid search")
        topic = definition_topic(query) if mode == "semantic" else None
        with self.db.request(self.rights.store, token, action="search", query=query,
                             fulltext=mode == "hybrid", touch_activity=touch_activity) as request:
            if required_source is not None:
                request.require_search_source(required_source)
            self.checkpoint("after_scope")
            profiles = set(request.profiles)
            selected = profiles & self.available & self.allowed_profiles
            rankings = []
            topic_priority = {}
            if mode != "semantic":
                rankings.append(request.exact())
            if mode == "hybrid":
                self.checkpoint("between_branches")
                rankings.append(request.fulltext())
            if mode != "exact":
                for profile in sorted(selected):
                    self.checkpoint("before_model")
                    question = self._encode(query, profile, True, kind=kind, budget=budget)
                    if topic:
                        ranking, matched = request.semantic_topic(profile, question, topic)
                        topic_priority.update(matched)
                    else:
                        ranking = request.semantic(profile, question)
                    rankings.append(ranking)
            scores = Counter()
            for ranking in rankings:
                for rank, anchor in enumerate(ranking, 1):
                    scores[anchor] += 1 / (60 + rank)
            pages = request.details(list(scores)) if scores else []

        tie_scores = {}
        if mode != "exact" and len(selected) > 1:
            frequencies = Counter(scores.values())
            tied = [page for page in pages if frequencies[scores[page["anchor"]]] > 1]
            if tied:
                # Compare tied passages in one transient space, using the last
                # query vector and its profile. Never compare raw index scores.
                with self._model_slot(profile, kind, budget) as lease:
                    self._authorize_route("rerank")
                    start = time.monotonic()
                    vectors = self.model.encode([p["passage"] for p in tied], profile)
                    lease.record(model_seconds=time.monotonic() - start)
                    self.stats["reranked"] += len(tied)
                    lease.check()
                    if budget:
                        budget.remaining()
                    for page, vector in zip(tied, vectors, strict=True):
                        tie_scores[page["anchor"]] = similarity(
                            question, {"profile": PROFILES[profile], "vector": vector})
        hits = []
        for page in pages:
            hit = {k: page[k] for k in ("document", "revision", "page", "text", "anchor")}
            hit.update(score=scores[page["anchor"]], summary=page["text"].splitlines()[-1][:160],
                       summary_origin="machine-extracted")
            hits.append(hit)
        # Two phrase matches must corroborate the topic before either
        # priority group can change the order of the semantic hits.
        if sum(priority == TopicPriority.PHRASE for priority in topic_priority.values()) < 2:
            topic_priority.clear()
        hits.sort(key=lambda hit: (-topic_priority.get(hit["anchor"], 0),
                                  -hit["score"], -tie_scores.get(hit["anchor"], 0), hit["anchor"]))
        self.checkpoint("before_output")
        if budget:
            budget.remaining()
        if mode != "exact" and not selected <= self.available & self.allowed_profiles:
            raise PermissionError("Model route unavailable")
        return {"hits": hits, "partial": bool(profiles - selected) and mode != "exact"}

    @measured
    @admitted
    def open(self, token, anchor, *, touch_activity=True):
        import pypdfium2 as pdfium
        from craft_shared.documents import _PDF_LOCK
        with self.db.request(self.rights.store, token, action="open", touch_activity=touch_activity) as request:
            self.checkpoint("after_scope")
            page = request.open(anchor)
        try:
            data = source(self.root, page["file"])
        except (ValueError, OSError):
            raise PermissionError() from None
        if digest(data) != page["revision"]:
            raise PermissionError()
        with _PDF_LOCK, closing(pdfium.PdfDocument(data)) as pdf, closing(pdf[page["page"]-1]) as view:
            buf = io.BytesIO()
            with closing(view.render(scale=1.5)) as bitmap, closing(bitmap.to_pil()) as image:
                image.save(buf, "PNG")
        result = {k: page[k] for k in ("document", "revision", "page", "anchor", "text")}
        result["image"] = base64.b64encode(buf.getvalue()).decode()
        self.checkpoint("before_output")
        return result

    @admitted
    def remove(self, label):
        """Retire an identifier without touching the operator's original file."""
        version, state = self.db.load()
        del state["items"][label]
        # Revoke first. An interrupted catalog commit leaves access denied.
        self.rights.retire(label)
        state.get("pending", {}).pop(label, None)
        state.setdefault("deleted", []).append(label)
        return self.db.commit(version, state)

    def export(self, directory, key):
        version, state = self.db.load()
        if state.get("pending"):
            raise ValueError("Incomplete generation")
        rights = _authority(self.rights.store.load()[1])
        package = {"version": version, "state": state, "authority": rights["revision"],
                   "issuer": rights["issuer"], "schema": 2}
        dump_snapshot(directory, package, key)
        if read_snapshot(directory, key) != package:
            raise ValueError("Snapshot mismatch")

    def confirm(self, directory, key, destination, control_key):
        """Confirm an export against the live source before losing that source."""
        if key == control_key or self.db is self.rights.store:
            raise ValueError("Separate keys and stores required")
        package = read_snapshot(directory, key)
        with self.rights.store.pinned() as (_, state), self.db.pinned() as (version, live):
            rights = _authority(state)
            if live.get("pending"):
                # Only unpublished page progress may lag behind the source.
                live["pending"] = {}
            elif package["version"] != version:
                raise PermissionError("Superseded export")
            if (package.get("schema") != 2 or package["version"] > version
                    or package["issuer"] != rights["issuer"]
                    or package["authority"] > rights["revision"]
                    or not live.get("items") or package["state"] != live
                    or set(rights["retired"]) != set(live.get("deleted", []))
                    or set(rights["retired"]) & live["items"].keys()):
                raise PermissionError("Export no longer matches the source")
            record = {"format": "recovery-1", "id": uuid.uuid4().hex, "rights": rights,
                      "snapshot": _fingerprint(package), "deleted": live.get("deleted", [])}
            dump_snapshot(destination, record, control_key)
            control = RecoveryControl(destination, control_key, _fingerprint(record))
            if control.read() != record:
                raise ValueError("Control mismatch")
        return control

    def restore(self, directory, key, *, control: RecoveryControl | None):
        version, state = self.db.load()
        if version or state:
            raise ValueError("Target must be empty")
        if (not isinstance(control, RecoveryControl) or key == control.key
                or self.db is self.rights.store):
            raise PermissionError("Independent confirmation required")
        record = control.read()
        package = read_snapshot(directory, key)
        state = package["state"]
        if (package.get("schema") != 2 or package["issuer"] != record["rights"]["issuer"]
                or state.get("pending") or set(record["deleted"]) & state["items"].keys()
                or _fingerprint(package) != record["snapshot"]):
            raise PermissionError("Unconfirmed catalog generation")
        for item in state["items"].values():
            if digest(source(self.root, item["file"])) != item["revision"]:
                raise ValueError("Source mismatch")
            for p in item["pages"]:
                if p["embedding"]["profile"] != PROFILES[item["profile"]]:
                    raise ValueError("Wrong profile")
                similarity(p["embedding"], p["embedding"])
        # A concurrent rights change must either precede this check or follow
        # publication. Session activity does not advance the grant revision.
        with self.rights.store.pinned() as (_, rights):
            if _authority(rights) != record["rights"]:
                raise PermissionError("Authority mismatch")
            self.db.commit(0, state)
