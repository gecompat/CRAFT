"""Local pilot: a versioned evidence catalog with a separate rights authority."""
import base64
from collections import Counter
from dataclasses import dataclass, field
from contextlib import closing
from hashlib import sha256
import io
import json
from pathlib import Path
import secrets
from functools import wraps
from contextvars import ContextVar
from collections import deque
import time
import uuid

import numpy as np
from craft_shared.documents import contains_phrase, extract_pdf, virtual_chunks
from craft_shared.governor import Governor
from craft_shared.policy import Route, Limits, Policy, Step
from .store import dump_snapshot, read_snapshot

PROFILES = {"A": "e5-small-fd1525a9:prefix-v1:mean:384:cos:v1",
            "B": "e5-small-fd1525a9:prefix-v1:mean:384:cos:reverse-v1"}


_request = ContextVar("request", default="")


def measured(method):
    """Keep process-local, content-free request summaries, including failures."""
    @wraps(method)
    def call(self, *args, **kwargs):
        request = uuid.uuid4().hex
        marker = _request.set(request)
        start = time.monotonic()
        outcome = "failed"
        try:
            result = method(self, *args, **kwargs)
            outcome = "completed"
            return result
        finally:
            attempts = [a for a in self.governor.history if a.attempt_id.startswith(request + "/")]
            self.usage.append({"request": request, "operation": method.__name__,
                               "seconds": time.monotonic()-start, "outcome": outcome,
                               "tokens": None, "cost": None,
                               "calls": [vars(a).copy() for a in attempts]})
            _request.reset(marker)
    return call


def digest(data):
    return sha256(data).hexdigest()


def source(root, name):
    if not name or Path(name).name != name or any(x in name for x in ("/", "\\", ":", "\0")):
        raise ValueError("Invalid source reference")
    path = root / name
    if path.is_symlink() or path.resolve().parent != root or not path.is_file():
        raise ValueError("Unavailable source")
    return path.read_bytes()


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


def _authority(state):
    """Only durable authorization decisions. Sessions are never restored."""
    if (not state.get("issuer") or not state.get("grants")
            or type(state.get("revision")) is not int or state["revision"] < 1):
        raise PermissionError("Unconfirmed authority")
    return {name: state[name] for name in ("issuer", "revision", "grants", "retired")}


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
        version, state = self.store.load()
        if not version:
            state.update(issuer=uuid.uuid4().hex, revision=0, retired=[])
        if not state.get("issuer"):
            raise PermissionError("Reconcile legacy authority before use")
        state["revision"] += 1
        state.setdefault("grants", {})[actor] = sorted(set(documents))
        if set(state["grants"][actor]).intersection(state["retired"]):
            raise PermissionError("Retired document identifier")
        # Old sessions must be renewed after any reduction of scope.
        for ticket in state.get("sessions", {}).values():
            if ticket["actor"] == actor:
                ticket["scope"] = sorted(set(ticket["scope"]) & set(documents))
        return self.store.commit(version, state)

    def retire(self, label):
        version, state = self.store.load()
        if label in state["retired"]:
            return
        state["retired"].append(label)
        state["revision"] += 1
        for labels in state["grants"].values():
            if label in labels:
                labels.remove(label)
        self.store.commit(version, state)

    def recover(self, control: RecoveryControl):
        """Bootstrap an empty authority from an independently confirmed record."""
        if self.store.load() != (0, {}):
            raise ValueError("Authority must be empty")
        return self.store.commit(0, _authority(control.read()["rights"]))

    def issue(self, actor):
        version, state = self.store.load()
        token = secrets.token_urlsafe(32)
        state.setdefault("sessions", {})[digest(token.encode())] = {
            "actor": actor, "scope": state["grants"][actor], "start": time.time(),
            "last": time.time()}
        self.store.commit(version, state)
        return token

    def check(self, token, *, touch=False):
        return self.session(token, touch=touch)[1]

    def session(self, token, *, touch=False):
        """Bind actor and effective scope to the same live authority snapshot."""
        for _ in range(5):
            version, state = self.store.load()
            session = state.get("sessions", {}).get(digest(token.encode()))
            now = time.time()
            if (not session or session["actor"] not in state["grants"]
                    or not (0 <= now-session["last"] < 900 and 0 <= now-session["start"] < 28800)):
                raise PermissionError()
            allowed = set(session["scope"]) & set(state["grants"].get(session["actor"], []))
            if touch and now - session["last"] > 1:
                session["last"] = now
                try:
                    self.store.commit(version, state)
                except RuntimeError:
                    continue
            return session["actor"], allowed, state["issuer"], state["revision"]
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

    def _active(self, state, scope):
        for label, item in state.get("items", {}).items():
            if label in scope and item.get("online", False):
                yield label, item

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

    def _encode(self, text, profile, query, guard):
        if profile not in self.available & self.allowed_profiles or not self.model:
            raise ValueError("Profile unavailable")
        with self.governor.slot(_request.get() + "/" + uuid.uuid4().hex,
                                kind="interactive" if query else "background",
                                allowed=guard, timeout=60) as lease:
            lease.check()
            self._authorize_route("query" if query else "index")
            start = time.monotonic()
            vector = self.model.encode([text], profile, query=query)[0]
            lease.record(model_seconds=time.monotonic()-start, cache_hit=False)
            self.stats["queries" if query else "passages"] += 1
            lease.check()
        return {"vector": vector, "profile": PROFILES[profile]}

    @measured
    def ingest(self, label, name, *, pipeline="v1", guard=lambda: True):
        """Keep unfinished page results separate from the published collection."""
        if not guard():
            raise PermissionError()
        data = source(self.root, name)
        revision = digest(data)
        version, state = self.db.load()
        if label in state.get("deleted", []):
            raise PermissionError("Retired document identifier")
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
            if not guard():
                raise PermissionError()
            if chunk["digest"] not in cache:
                cache[chunk["digest"]] = self._encode(chunk["text"], profile, False, guard)
                version = self.db.commit(version, state)
            chunk["embedding"] = cache[chunk["digest"]]
            chunk["anchor"] = digest(json.dumps(
                [label, revision, pipeline, profile, chunk["anchor"]]).encode())
            self.checkpoint("page")
        if (not guard() or profile not in self.available & self.allowed_profiles
                or digest(source(self.root, name)) != revision):
            raise PermissionError()
        state["items"][label] = {"revision": revision, "file": name, "profile": profile,
                                 "pages": chunks, "pipeline": pipeline, "online": True}
        del working[label]
        self.db.commit(version, state)
        return revision

    @measured
    def rebuild(self, label, profile, *, guard):
        """Publish a new profile only after all stored inputs were processed."""
        generation, state = self.db.load()
        item = state["items"][label]
        if not guard() or not item["online"] or profile not in PROFILES:
            raise PermissionError()
        for page in item["pages"]:
            page["embedding"] = self._encode(page["text"], profile, False, guard)
            self.checkpoint("rebuild")
        if (not guard() or profile not in self.available & self.allowed_profiles
                or digest(source(self.root, item["file"])) != item["revision"]):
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
    def search(self, token, query, mode="hybrid"):
        if mode not in ("exact", "semantic", "hybrid") or not query.strip() or len(query) > 1024:
            raise ValueError("Invalid search")
        permitted = self.rights.check(token, touch=True)
        generation, state = self.db.load()
        items = dict(self._active(state, permitted))
        profiles = {item["profile"] for item in items.values()}
        selected = profiles & self.available & self.allowed_profiles
        partial = bool(profiles - selected) and mode != "exact"
        rankings = []
        if mode != "semantic":
            matches = [p["anchor"] for item in items.values() for p in item["pages"]
                       if contains_phrase(p["blocks"], query)]
            rankings.append(sorted(matches))
        if mode != "exact":
            for profile in sorted(selected):
                self.checkpoint("before_model")
                def guard():
                    return (selected <= self.available & self.allowed_profiles and
                            items.keys() <= self.rights.check(token))
                question = self._encode(query, profile, True, guard)
                scores = [(similarity(question, p["embedding"]), p["anchor"])
                          for item in items.values() if item["profile"] == profile
                          for p in item["pages"]]
                rankings.append([a for _, a in sorted(scores, reverse=True)])
        scores = Counter()
        for ranking in rankings:
            for rank, anchor in enumerate(ranking, 1):
                scores[anchor] += 1/(60+rank)
        # A rank-one singleton in a small partition otherwise wins every
        # tie by identifier. Re-score tied candidates in one transient
        # space. Never compare raw distances from different indexes.
        tie_scores = {}
        if mode != "exact" and len(selected) > 1:
            frequencies = Counter(scores.values())
            tied = [p for item in items.values() for p in item["pages"]
                    if scores[p["anchor"]] and frequencies[scores[p["anchor"]]] > 1]
            if tied:
                # Use the last authorized query vector, with its own profile.
                with self.governor.slot(_request.get() + "/" + uuid.uuid4().hex, kind="interactive",
                                        allowed=guard, timeout=60) as lease:
                    lease.check()
                    self._authorize_route("rerank")
                    start = time.monotonic()
                    vectors = self.model.encode([p["text"] for p in tied], profile)
                    lease.record(model_seconds=time.monotonic()-start)
                    self.stats["reranked"] += len(tied)
                    lease.check()
                    for p, vector in zip(tied, vectors, strict=True):
                        tie_scores[p["anchor"]] = similarity(
                            question, {"profile": PROFILES[profile], "vector": vector})
        self.checkpoint("before_output")
        current = self.rights.check(token)
        if (not items.keys() <= current or generation != self.db.load()[0]
                or (mode != "exact" and not selected <= self.available & self.allowed_profiles)):
            raise PermissionError()
        hits = []
        for label, item in items.items():
            for page in item["pages"]:
                if page["anchor"] in scores:
                    hits.append({"document": label, "revision": item["revision"],
                                 "page": page["page"], "text": page["evidence"],
                                 "anchor": page["anchor"], "score": scores[page["anchor"]],
                                 "summary": page["evidence"].splitlines()[-1][:160],
                                 "summary_origin": "machine-extracted"})
        return {"hits": sorted(hits, key=lambda h: (
                    -h["score"], -tie_scores.get(h["anchor"], 0), h["anchor"])),
                "partial": partial}

    @measured
    def open(self, token, anchor):
        import pypdfium2 as pdfium
        from craft_shared.documents import _PDF_LOCK
        version, state = self.db.load()
        for label, item in self._active(state, self.rights.check(token, touch=True)):
            for p in item["pages"]:
                if not secrets.compare_digest(p["anchor"], anchor):
                    continue
                try:
                    data = source(self.root, item["file"])
                except (ValueError, OSError):
                    raise PermissionError() from None
                if digest(data) != item["revision"]:
                    raise PermissionError()
                with _PDF_LOCK, closing(pdfium.PdfDocument(data)) as pdf, closing(pdf[p["page"]-1]) as page:
                    buf = io.BytesIO()
                    with closing(page.render(scale=1.5)) as bitmap:
                        bitmap.to_pil().save(buf, "PNG")
                if label not in self.rights.check(token) or version != self.db.load()[0]:
                    raise PermissionError()
                return {"document": label, "page": p["page"], "revision": item["revision"], "anchor": anchor,
                        "text": p["evidence"], "image": base64.b64encode(buf.getvalue()).decode()}
        raise PermissionError()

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
        with self.db.pinned() as (version, live), self.rights.store.pinned() as (_, state):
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
