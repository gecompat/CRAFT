"""Optional, read-only client access to a single operator-selected context."""

import re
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

    def _retrieve(self, token, name, value):
        basis = self.store.basis()
        if basis[2] != self._issuer or not {"basis", "released"} <= signature(self._module).parameters.keys():
            raise PermissionError
        checked = set()
        with self.catalog.db.request(self.catalog.rights.store, token, action="knowledge",
                                     clock=self._clock) as request:
            if request.issuer != self._issuer:
                raise PermissionError
            context = request.actor, self.domain, self.customer

            def validate(label, revision, independent):
                file = request.source(label, revision, independent=independent)
                if file is None:
                    return False
                if digest(source(self.catalog.root, file)) != revision:
                    return False
                checked.add((file, revision))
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
            kb = self._module(self.store, guard=guard, released=released,
                              clock=lambda: request.cutoff, basis=basis)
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
            # Only delivery context and physical integrity remain live.
            if (context[1:] != (self.domain, self.customer)
                    or any(digest(source(self.catalog.root, file)) != revision
                           for file, revision in checked)):
                raise PermissionError

        self.catalog.checkpoint("before_output")
        return result, verify


def _public(item, *fields):
    if not all(isinstance(item[field], str) for field in fields):
        raise ValueError("Invalid knowledge result")
    return {field: item[field] for field in fields}
