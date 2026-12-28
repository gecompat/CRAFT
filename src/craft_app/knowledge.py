"""Optional, read-only client access to a single operator-selected context."""

from inspect import signature
from math import isfinite
import re
from threading import Lock
from typing import NamedTuple

from .authority import resolve_session
from .service import _source_path, _stamp, digest, source


def bind_authority(store, expected_issuer):
    """Trusted setup only. Use an independently verified authority ID."""
    if not isinstance(expected_issuer, str) or not re.fullmatch("[0-9a-f]{32}", expected_issuer):
        raise ValueError("Invalid issuer")

    def bind(state):
        if "craft_issuer" in state:
            raise PermissionError("Already bound")
        state["craft_issuer"] = expected_issuer

    store.update(bind)


class _Binding(NamedTuple):
    catalog: object
    authority: object
    db: object
    root: object
    store: object


class KnowledgeService:
    """Keep PDF search independent of the module and its availability."""

    def __init__(self, catalog, store, domain, customer, *, clock=None):
        from craft_knowledge.core import Knowledge

        if not all(isinstance(s, str) and s.strip() for s in (domain, customer)):
            raise ValueError("An explicit domain and customer are required")
        self.catalog = catalog
        self.store = store
        self._issuer = store.basis()[2]
        if not self._issuer or self._issuer != catalog.rights.store.load()[1].get("issuer"):
            raise PermissionError("Unconfirmed authority")
        self.domain = domain
        self.customer = customer
        self._clock = clock
        self._module = Knowledge

    def search(self, token, query, mode="hybrid"):
        return self.catalog.search(token, query, mode)

    def open(self, token, anchor):
        return self.catalog.open(token, anchor)

    def knowledge_request(self, token, name, value, *, before_send=None):
        """Return only public fields. Never expose source identifiers or diagnostics."""
        try:
            result, verify = self._retrieve(token, name, value)
            if before_send is not None:
                before_send(verify)
            verify()
            return result
        except Exception:
            # Missing records, denied access and unavailable knowledge all look alike.
            raise PermissionError("Unavailable.") from None

    def prepare_knowledge_request(self, token, name, value, *, owner):
        """Return a single-use handoff for a trusted search or lookup adapter."""
        try:
            if (type(owner) is not tuple or len(owner) != 2 or not all(type(part) is str and part for part in owner)
                    or name not in ("knowledge_search", "knowledge_open")):
                raise PermissionError
            return self._retrieve(token, name, value, owner=owner)
        except Exception:
            raise PermissionError("Unavailable.") from None

    def _retrieve(self, token, name, value, *, owner=None):
        catalog, store = self.catalog, self.store
        authority, db, root = catalog.rights.store, catalog.db, catalog.root
        basis = store.basis()
        if basis[2] != self._issuer or not {"basis", "released"} <= signature(self._module).parameters.keys():
            raise PermissionError
        checked = set()
        options = {"action": "knowledge", "clock": self._clock}
        if owner is not None:
            options["touch_activity"] = False
        with db.request(authority, token, **options) as request:
            if request.issuer != self._issuer or (owner is not None and owner != (request.issuer, request.actor)):
                raise PermissionError
            context = request.actor, self.domain, self.customer
            revision_at_admission = request.revision if owner is not None else None

            def validate(label, revision, independent):
                file = request.source(label, revision, independent=independent)
                if file is None:
                    return False
                if digest(source(root, file)) != revision:
                    return False
                checked.add((label, revision, file, independent))
                return True

            def guard(reader, domain, customer, label, revision):
                return ((reader, domain, customer) == context
                        and validate(label, revision, False))

            def released(label, revision):
                # Called only for a separately approved statement selected by
                # the knowledge store. No access to its case is conferred.
                return validate(label, revision, True)

            # The module accepts this immutable generation only if it still
            # matches immediately after the application's admission point.
            kb = self._module(store, guard=guard, released=released,
                              clock=lambda: request.cutoff, basis=basis)
            if owner is not None:
                select = kb.prepare_search if name == "knowledge_search" else kb.prepare_open
                result = select(*context, value)
            elif name == "knowledge_search":
                result = {"hits": [_public(item, "key", "text")
                                   for item in kb.search(*context, value)]}
            elif name == "knowledge_skills":
                result = {"skills": [_public(item, "key", "name") for item in kb.skills(*context)]}
            elif name == "knowledge_skill":
                result = _public(kb.skill(*context, value), "key", "name", "claim")
            elif name == "knowledge_run":
                result = _public(kb.run_skill(*context, value), "key", "text")
            elif name == "knowledge_open":
                result = _public(kb.open(*context, value), "key", "text")
            else:
                raise PermissionError

        self.catalog.checkpoint("before_output")
        if owner is not None:
            return self._delivery(token, name, result, owner=owner, scope=context[1:],
                                  revision_at_admission=revision_at_admission,
                                  binding=_Binding(catalog, authority, db, root, store), origins=frozenset(checked))

        files = {(file, revision) for _, revision, file, _ in checked}

        def verify():
            # Only delivery context and physical integrity remain live.
            if (context[1:] != (self.domain, self.customer)
                    or any(digest(source(self.catalog.root, file)) != revision
                           for file, revision in files)):
                raise PermissionError

        return result, verify

    def _delivery(self, token, name, prepared, *, owner, scope, revision_at_admission, binding, origins):
        attempt = Lock()
        catalog, authority, db, root, store = binding
        files = {(file, revision) for _, revision, file, _ in origins}
        required = {label for label, _, _, independent in origins if not independent}

        def same_context():
            return (self.catalog is catalog and self.store is store and scope == (self.domain, self.customer)
                    and catalog.rights.store is authority and catalog.db is db and catalog.root == root)

        def deliver(write, *, max_duration):
            started = False

            def handoff(value):
                nonlocal started
                result = ({"hits": [_public(item, "key", "text") for item in value]}
                          if name == "knowledge_search" else _public(value, "key", "text"))
                if not same_context():
                    raise PermissionError
                started = True
                return write(result)

            try:
                if (not attempt.acquire(blocking=False) or not callable(write) or not same_context()
                        or type(max_duration) not in (int, float) or not isfinite(max_duration) or max_duration <= 0):
                    raise PermissionError
                stamps = {}
                for file, revision in files:
                    stamp = _stamp(_source_path(root, file).stat())
                    if digest(source(root, file, expected=stamp)) != revision:
                        raise PermissionError
                    stamps[file] = stamp

                with authority.pinned_with_clock() as (_, state, sql_clock), db.pinned() as (_, metadata):
                    items = metadata.get("items", {})
                    for label, revision, file, _ in origins:
                        item = items.get(label, {})
                        if (item.get("online") is not True or item.get("revision") != revision
                                or item.get("file") != file or label in metadata.get("deleted", ())
                                or label in state["retired"]):
                            raise PermissionError
                    def clock():
                        if (not same_context() or any(_stamp(_source_path(root, file).stat()) != stamp
                                                      for file, stamp in stamps.items())):
                            raise PermissionError
                        now = sql_clock()
                        actor, allowed, issuer, revision = resolve_session(state, token, now)
                        _, through_delivery, _, _ = resolve_session(state, token, now + max_duration)
                        if ((issuer, actor) != owner or revision != revision_at_admission
                                or not required <= allowed & through_delivery):
                            raise PermissionError
                        return now

                    return prepared.deliver(handoff, clock=clock, max_duration=max_duration)
            except Exception:
                if started:
                    raise
                raise PermissionError("Unavailable.") from None

        return deliver


def _public(item, *fields):
    if not all(isinstance(item[field], str) for field in fields):
        raise ValueError("Invalid knowledge result")
    return {field: item[field] for field in fields}
