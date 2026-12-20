"""Optional, read-only client access to a single operator-selected context."""

import math
import re
import time
from inspect import signature

from .service import digest, source


def bind_authority(store, expected_issuer):
    """Trusted setup only. Use an independently verified authority ID."""
    if not isinstance(expected_issuer, str) or not re.fullmatch("[0-9a-f]{32}", expected_issuer):
        raise ValueError("Invalid issuer")

    def bind(state):
        if "craft_issuer" in state:
            raise PermissionError("Already bound")
        state["craft_issuer"] = expected_issuer

    store.update(bind)


class KnowledgeService:
    """Keep PDF search independent of the module and its availability."""

    def __init__(self, catalog, store, domain, customer, *, clock=None):
        from craft_knowledge.core import Knowledge

        if not all(isinstance(s, str) and s.strip() for s in (domain, customer)):
            raise ValueError("An explicit domain and customer are required")
        self.catalog = catalog
        self.store = store
        self._issuer = store.read().get("craft_issuer")
        if not self._issuer or self._issuer != catalog.rights.store.load()[1].get("issuer"):
            raise PermissionError("Unconfirmed authority")
        self.domain = domain
        self.customer = customer
        self._clock = clock if clock is not None else lambda: time.time()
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

    def _retrieve(self, token, name, value):
        session = self.catalog.rights.session(token, touch=True)
        actor, scope, _, _ = session
        if not isinstance(actor, str) or not actor.strip():
            raise PermissionError
        context = actor, self.domain, self.customer
        _, authority = self.catalog.rights.store.load()
        if (authority["issuer"], authority["revision"]) != session[2:]:
            raise PermissionError
        retired = set(authority["retired"])
        version, metadata = self.catalog.db.load()
        generation = self.store.generation()
        if self._issuer != session[2] or self.store.read().get("craft_issuer") != self._issuer:
            raise PermissionError
        checked = set()

        def current(label, revision):
            # An independently released lesson still depends on the validity
            # of its origin. This check grants no access to the original page.
            item = metadata.get("items", {}).get(label)
            if label in retired or not item or not item["online"] or item["revision"] != revision:
                return False
            try:
                if digest(source(self.catalog.root, item["file"])) != revision:
                    return False
            except (OSError, ValueError):
                return False
            checked.add((label, revision))
            return True

        def guard(reader, domain, customer, label, revision):
            return ((reader, domain, customer) == context and label in scope
                    and current(label, revision))

        # A legacy module accepting arbitrary keywords might silently ignore
        # the callback. Require the explicit contract even for unbounded data.
        if "on_expiry" not in signature(self._module).parameters:
            raise PermissionError
        deadline = None

        def on_expiry(value):
            nonlocal deadline
            if type(value) not in (int, float) or not math.isfinite(value):
                raise PermissionError
            deadline = value if deadline is None else min(deadline, value)

        kb = self._module(self.store, guard=guard, current=current,
                          clock=self._clock, on_expiry=on_expiry)
        if name == "knowledge_search":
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

        def verify():
            # This closure belongs to one result. A transport repeats it only
            # after assembling its output, with the time check last.
            if (context != (actor, self.domain, self.customer)
                    or not all(current(*pair) for pair in checked)
                    or version != self.catalog.db.load()[0]
                    or self.store.read().get("craft_issuer") != session[2]
                    or session != self.catalog.rights.session(token)
                    or generation != self.store.generation()):
                raise PermissionError
            if deadline is not None:
                now = self._clock()
                if type(now) not in (int, float) or not math.isfinite(now) or now >= deadline:
                    raise PermissionError

        self.catalog.checkpoint("before_output")
        return result, verify


def _public(item, *fields):
    if not all(isinstance(item[field], str) for field in fields):
        raise ValueError("Invalid knowledge result")
    return {field: item[field] for field in fields}
