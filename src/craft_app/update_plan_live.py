"""Durable traffic control for a one-host SQL catalog update plan."""

from contextlib import ExitStack, contextmanager
from hashlib import sha256

from ._maintenance_gate import MaintenanceGate
from .authority import resolve_session
from .service import _authority
from .store import _encode
from .update_plan import PlanError
from .update_plan_protection import SqlProtectionEvidence

def _digest(state):
    return sha256(_encode(state)).hexdigest()


def _observation(catalog, authority, generation, data, policy, name):
    if (set(data.get("deleted", ())) - set(policy["retired"])
            or set(data.get("items", ())) & set(policy["retired"])):
        raise PlanError(f"Unreconciled catalog deletions for {name}.")
    return {"catalog": catalog._identity, "authority": authority._identity,
            "generation": generation, "data": _digest(data), "issuer": policy["issuer"],
            "rights_revision": policy["revision"], "rights": _digest(policy)}


def _confirm_continuity(prior, live, name):
    if prior is None or any(prior[field] != live[field] for field in
                            ("catalog", "authority", "generation", "data", "issuer")):
        raise PlanError(f"The confirmed catalog generation changed for {name}.")
    if (live["rights_revision"] < prior["rights_revision"]
            or live["rights_revision"] == prior["rights_revision"] and live["rights"] != prior["rights"]):
        raise PlanError(f"The confirmed protection history changed for {name}.")


def supervised_readiness(catalog, token, *, knowledge):
    """Verify a sealed startup without admitting a search or touching the session."""
    data, authority = catalog.db, catalog.rights.store
    with data._gate._startup(data._identity) as evidence:
        if evidence is not None:
            if (knowledge or len(evidence) != 1
                    or data._runtime != "catalog" or authority._runtime != "authority"):
                raise PlanError("This portal cannot verify readiness under the sealed SQL gate.")
            (name, prior), = evidence.items()
            with authority._pinned(verify=True) as (_, state), data._pinned(verify=True) as (generation, payload):
                resolve_session(state, token, authority.now())
                current = _observation(data, authority, generation, payload, _authority(state), name)
                _confirm_continuity(prior, current, name)
        return evidence is not None


class LiveMaintenanceBackend:
    """Preserve live SQL catalog data under a trusted, software-only package adapter.

    SqlProtectionEvidence pins independent receipts through gate release.
    Other trusted deployments may supply an affirmative verification callback.
    """

    def __init__(self, gate, deployment, catalogs, *, check_protection):
        from .update_plan_installer import InstalledReleaseBackend

        self.gate = gate
        self.deployment = deployment
        self.catalogs = dict(catalogs)
        self.check_protection = check_protection
        catalog_stores = {}
        authority_stores = {}
        for catalog, rights in self.catalogs.values():
            if (catalog._runtime != "catalog" or rights.store._runtime != "authority"
                    or catalog._identity == rights.store._identity
                    or catalog._gate is None or catalog._gate.path != gate.path
                    or rights.store._gate is not None):
                raise PlanError("Use separate live SQL stores bound to the maintenance gate.")
            if (catalog_stores.setdefault(catalog._identity, catalog) is not catalog
                    or authority_stores.setdefault(rights.store._identity, rights.store) is not rights.store):
                raise PlanError("Shared catalog bindings must use the same SQL store handles.")
        if (catalog_stores.keys() & authority_stores.keys()
                or not (isinstance(check_protection, SqlProtectionEvidence) or callable(check_protection))):
            raise PlanError("Independent live protection evidence is required.")
        if isinstance(deployment, InstalledReleaseBackend):
            binding = self.catalogs.get(deployment.instance)
            if (not isinstance(check_protection, SqlProtectionEvidence)
                    or binding is None or binding[0] is not deployment.catalog
                    or binding[1].store is not deployment.authority):
                raise PlanError("Bind the installed bundle to its SQL stores and independent SQL evidence.")

    def authorize(self, plan, approval):
        self._affected(plan)
        self.deployment.authorize(plan, approval)

    def authorize_version_rules(self, instance, approval):
        self.deployment.authorize_version_rules(instance, approval)

    def version_rules(self, instance):
        return self.deployment.version_rules(instance)

    def observe(self, instance):
        return self.deployment.observe(instance)

    def _affected(self, plan):
        scope = {step.instance for step in plan.steps}
        if not scope or scope - self.catalogs.keys() or ":" in plan.key:
            raise PlanError("Every live plan step requires an explicit catalog binding.")
        return sorted(scope)

    @contextmanager
    def _pin(self, names, expected=None):
        with ExitStack() as stack:
            evidence = {}
            pins, proofs = {}, {}
            # Authority before catalog, matching request admission. One pin per
            # store identity even when several software components share it.
            for name in names:
                _, rights = self.catalogs[name]
                store = rights.store
                if store._identity not in pins:
                    _, current = stack.enter_context(store._pinned(verify=True))
                    pins[store._identity] = _authority(current)
            for name in names:
                catalog, rights = self.catalogs[name]
                current = pins[rights.store._identity]
                verifier = self.check_protection
                if isinstance(verifier, SqlProtectionEvidence):
                    pair = catalog._identity, rights.store._identity
                    if pair not in proofs:
                        proofs[pair] = stack.enter_context(verifier.pin(rights.store, current, catalog=catalog))
                    confirmed = proofs[pair]
                else:
                    confirmed = verifier(name, current)
                if confirmed is not True:
                    raise PlanError(f"Current protection could not be confirmed for {name}.")
                if catalog._identity not in pins:
                    pins[catalog._identity] = stack.enter_context(catalog._pinned(verify=True))
                generation, data = pins[catalog._identity]
                live = _observation(catalog, rights.store, generation, data, current, name)
                if expected is not None:
                    _confirm_continuity(expected.get(name), live, name)
                evidence[name] = live
            yield evidence

    def check(self, step, current, target, *, mode, operation, origin):
        key, _, _ = operation.partition(":")
        with self.gate._held(key) as evidence:
            with self._pin([step.instance], evidence):
                self.deployment.check(step, current, target, mode=mode, operation=operation,
                                      origin=origin)

    def quiesce(self, plan):
        scope = self._affected(plan)
        identities = {self.catalogs[name][0]._identity for name in scope}
        self.gate._seal(plan, identities, lambda: self._pin(scope))
        self.deployment.quiesce(plan)

    def switch(self, step, current, target, *, mode, operation, origin):
        key, _, _ = operation.partition(":")
        with self.gate._held(key) as evidence:
            if evidence is None:
                raise PlanError("Close the catalog write boundary before switching packages.")
            with self._pin(sorted(evidence), evidence):
                self.deployment.switch(step, current, target, mode=mode, operation=operation,
                                       origin=origin)

    def effect(self, step, current, origin, operation):
        return self.deployment.effect(step, current, origin, operation)

    def verify(self, plan, versions):
        with self.gate._held(plan.key, plan.fingerprint) as evidence:
            if evidence is None or set(evidence) != set(self._affected(plan)):
                raise PlanError("The maintenance catalog scope could not be confirmed.")
            with self._pin(sorted(evidence), evidence):
                self.deployment.verify(plan, versions)

    def release(self, plan, versions):
        scope = self._affected(plan)
        identities = {self.catalogs[name][0]._identity for name in scope}

        @contextmanager
        def verify(evidence):
            if set(evidence) != set(scope):
                raise PlanError("The maintenance catalog scope could not be confirmed.")
            with self._pin(scope, evidence):
                self.deployment.quiesce(plan)
                self.deployment.verify(plan, versions)
                self.deployment.release(plan, versions)
                yield

        self.gate._release(plan, identities, versions, verify)
