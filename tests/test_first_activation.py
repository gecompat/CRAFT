"""Exercise personal activation against the live, in-memory authority."""

from contextlib import contextmanager
from dataclasses import replace
import unittest
from unittest.mock import patch

from craft_app.accounts import LocalAccounts, UserCreationWriteUnconfirmed
from craft_app.activation import FirstActivation, VerifiedActivationFactor
from craft_app.creation_confirmation import VerifiedFactorEvent
from craft_app.service import Rights, _authority, digest
from craft_app.store import Store


PASSWORD = "Synthetic creator passphrase"
PERSONAL = "Synthetic personal passphrase"
REFERENCE = "1" * 32
FACTOR = "2" * 32
SCOPE = "synthetic-east"
LOGIN = "test-recipient"
NAME = "Synthetic Recipient"
NEW_REFERENCE = "7" * 32
NEW_REVISION = "8" * 32
NEW_LOGIN = "test-new-recipient"


class ActivationTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.now = 100.0
        self.sequence = 0
        self.admin_end = 200
        self.admin = self.factor = False
        self.change_proof = lambda proof: proof
        clock = patch.object(self.store, "now", side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.rights = Rights(self.store)
        self.accounts = LocalAccounts(self.rights, verify_user_creation_factor=self.verify,
                                      verified_os_identity=lambda: ("test-os", "test-id"))
        self.creator = self.accounts.provision("test-creator", "Synthetic Creator", PASSWORD)
        self.token = self.accounts.sign_in("test-creator", PASSWORD)
        self.accounts.set_user_creation(self.creator, SCOPE, enabled=True)
        self.accounts.set_user_creation_factor(self.creator, "test-creator-factor", enabled=True)
        self.params = (self.token, SCOPE, LOGIN, NAME)
        self.flow = FirstActivation(self.accounts, pin_admin=self.pin_admin, pin_factor=self.pin_factor)
        self.accounts.prepare_user_account(*self.params, reference=REFERENCE, confirmation=self.confirm())

    def verify(self, challenge, response):
        self.sequence += 1
        return VerifiedFactorEvent(challenge, self.sequence, self.now + 15)

    def confirm(self):
        return self.accounts.confirm_user_creation(self.token, SCOPE, PASSWORD, "test-proof")

    @contextmanager
    def pin_admin(self, token):
        if self.token != token:
            raise PermissionError()
        self.admin = True
        try:
            yield self.admin_end
        finally:
            self.admin = False

    @contextmanager
    def pin_factor(self, challenge, response):
        if response != "test-verified":
            raise ValueError("private verifier details")
        self.factor = True
        try:
            yield self.change_proof(VerifiedActivationFactor(challenge, FACTOR, 5, self.now + 10))
        finally:
            self.factor = False

    def issue(self):
        return self.flow.issue(*self.params, reference=REFERENCE, confirmation=self.confirm(),
                               expires_at=self.now + 80)

    def status(self):
        return self.flow.status(*self.params, reference=REFERENCE)["status"]

    def activate(self, invite):
        return self.flow.activate(REFERENCE, invite, PERSONAL, "test-verified")

    def denied(self, fn, *args, **kwargs):
        before = self.store.load()
        with self.assertRaises(PermissionError) as error:
            fn(*args, **kwargs)
        self.assertEqual(self.store.load(), before)
        return str(error.exception)

    def prepare_and_issue(self, confirmation, *, reference=NEW_REFERENCE, revision=NEW_REVISION,
                          login=NEW_LOGIN, expires_at=180.0):
        return self.flow.prepare_and_issue(self.token, SCOPE, login, NAME, reference=reference,
                                           confirmation=confirmation, expires_at=expires_at, revision=revision)

    def new_status(self):
        return self.flow.status(self.token, SCOPE, NEW_LOGIN, NAME, reference=NEW_REFERENCE)

    def test_prepare_and_issue_publishes_both_records_with_one_confirmation(self):
        proof = self.confirm()
        version, before = self.store.load()
        commit = self.store.commit

        def guarded(generation, state, *, valid_during):
            self.assertTrue(self.admin)
            self.assertIn(NEW_REFERENCE, state["pending_user_creations"])
            self.assertIn(NEW_REFERENCE, state["first_activations"])
            self.assertNotIn("user_creation_confirmation", state["sessions"][digest(self.token.encode())])
            self.assertEqual(valid_during, (100.0, 115.0))
            return commit(generation, state, valid_during=valid_during)

        with patch.object(self.flow, "_admin", wraps=self.pin_admin) as admin:
            with patch.object(self.store, "commit", side_effect=guarded) as write:
                issued = self.prepare_and_issue(proof)
            admin.assert_called_once_with(self.token)
            write.assert_called_once()
        self.assertFalse(self.admin)
        invitation = issued.pop("invitation")
        status = {"reference": NEW_REFERENCE, "status": "invited", "revision": NEW_REVISION}
        self.assertEqual(issued, {**status, "expires_at": 180.0})
        self.assertEqual(self.new_status(), status)
        committed, after = self.store.load()
        self.assertEqual(committed, version + 1)
        self.assertEqual(after["local_accounts"], before["local_accounts"])
        self.assertEqual(after["grants"], before["grants"])
        verifier = after["first_activations"][NEW_REFERENCE]["verifier"]
        self.assertTrue(verifier == digest(invitation.encode()) and invitation not in str(after))
        self.denied(self.prepare_and_issue, proof, reference="9" * 32, login="test-unused")
        self.assertEqual(self.flow.activate(NEW_REFERENCE, invitation, PERSONAL, "test-verified"),
                         {"reference": NEW_REFERENCE, "status": "activated"})
        self.denied(self.flow.activate, NEW_REFERENCE, invitation, PERSONAL, "test-verified")

    def test_prepare_and_issue_checks_each_deadline_at_the_store_write(self):
        commit = self.store.commit
        for boundary in ("admin", "ticket", "grant", "account", "confirmation", "invitation"):
            with self.subTest(boundary=boundary):
                self.now = 100.0
                self.admin_end = 103.0 if boundary == "admin" else 200.0
                self.accounts.set_user_creation(self.creator, SCOPE, enabled=True,
                                                valid_until=103.0 if boundary == "grant" else None)
                self.rights.policy(self.creator, valid_until=103.0 if boundary == "account" else None)
                version, state = self.store.load()
                ticket = state["sessions"][digest(self.token.encode())]
                if boundary == "ticket":
                    ticket["expires"] = 103.0
                else:
                    ticket.pop("expires", None)
                commit(version, state)
                proof = self.confirm()
                deadline = 115.0 if boundary == "confirmation" else 103.0

                def expire(version, state, *, valid_during):
                    self.assertTrue(self.admin)
                    self.assertIn(NEW_REFERENCE, state["pending_user_creations"])
                    self.assertIn(NEW_REFERENCE, state["first_activations"])
                    self.assertEqual(valid_during, (100.0, deadline))
                    self.now = deadline
                    return commit(version, state, valid_during=valid_during)

                with patch.object(self.store, "commit", side_effect=expire) as write:
                    self.denied(self.prepare_and_issue, proof,
                                expires_at=103.0 if boundary == "invitation" else 180.0)
                    write.assert_called_once()
                _, current = self.store.load()
                self.assertNotIn(NEW_REFERENCE, current["pending_user_creations"])
                self.assertNotIn(NEW_REFERENCE, current.get("first_activations", {}))

    def test_prepare_and_issue_denies_withdrawal_even_if_scope_is_restored(self):
        other_scope = "synthetic-west"
        self.accounts.set_user_creation(self.creator, other_scope, enabled=True)
        other_token = self.accounts.sign_in("test-creator", PASSWORD)
        self.accounts.confirm_user_creation(other_token, other_scope, PASSWORD, "test-proof")
        other_session = digest(other_token.encode())
        proof = self.confirm()
        commit = self.store.commit
        attempted = []

        def withdraw_and_restore(version, state, *, valid_during=None):
            if valid_during is not None:
                self.assertTrue(self.admin)
                attempted.append(version)
                self.accounts.set_user_creation(self.creator, SCOPE, enabled=False)
                self.accounts.set_user_creation(self.creator, SCOPE, enabled=True)
            return commit(version, state, valid_during=valid_during)

        with patch.object(self.store, "commit", side_effect=withdraw_and_restore):
            with self.assertRaises(PermissionError):
                self.prepare_and_issue(proof)
        self.assertEqual(len(attempted), 1)
        _, state = self.store.load()
        self.assertNotIn(NEW_REFERENCE, state["pending_user_creations"])
        self.assertNotIn(NEW_REFERENCE, state.get("first_activations", {}))
        self.assertIn("user_creation_confirmation", state["sessions"][other_session])
        self.denied(self.prepare_and_issue, proof)
        self.assertEqual(self.prepare_and_issue(self.confirm())["status"], "invited")

    def test_prepare_and_issue_recovers_from_lost_write_reply_without_reissuing(self):
        proof = self.confirm()
        commit = self.store.commit
        version, _ = self.store.load()

        def lose_reply(*args, **kwargs):
            self.assertTrue(self.admin)
            commit(*args, **kwargs)
            raise RuntimeError("synthetic acknowledgement lost")

        with patch.object(self.store, "commit", side_effect=lose_reply) as write:
            with self.assertRaises(UserCreationWriteUnconfirmed) as error:
                self.prepare_and_issue(proof)
            write.assert_called_once()
        self.assertNotIn("synthetic acknowledgement lost", str(error.exception))
        current, state = self.store.load()
        self.assertEqual(current, version + 1)
        self.assertIn(NEW_REFERENCE, state["pending_user_creations"])
        outcome = {"reference": NEW_REFERENCE, "status": "invited", "revision": NEW_REVISION}
        self.assertEqual(self.new_status(), outcome)
        self.assertEqual(self.store.load(), (current, state))
        self.denied(self.prepare_and_issue, self.confirm())
        self.assertEqual(self.new_status(), outcome)

    def test_prepare_and_issue_refuses_name_reference_and_confirmation_collisions(self):
        proof = self.confirm()
        for overrides in ({"login": "TEST-RECIPIENT"}, {"login": "Test-Creator"},
                          {"reference": REFERENCE}, {"revision": "invalid"}):
            with self.subTest(fields=tuple(overrides)):
                self.denied(self.prepare_and_issue, proof, **overrides)
        self.denied(self.prepare_and_issue, None)
        self.denied(FirstActivation(self.accounts).prepare_and_issue, self.token, SCOPE, NEW_LOGIN, NAME,
                    reference=NEW_REFERENCE, confirmation=proof, expires_at=180.0, revision=NEW_REVISION)
        self.prepare_and_issue(proof)
        fresh = self.confirm()
        self.denied(self.prepare_and_issue, fresh, login="test-unused", revision="9" * 32)
        self.denied(self.prepare_and_issue, fresh, reference="9" * 32, login=NEW_LOGIN.upper())
        self.assertEqual(self.new_status()["revision"], NEW_REVISION)

    def test_exact_issue_atomic_enrollment_and_fresh_login_only(self):
        self.assertEqual(self.status(), "pending")
        invite = self.issue()
        issuer, actor = self.flow.inspect(REFERENCE, invite)
        _, before = self.store.load()
        self.assertEqual(issuer, before["issuer"])
        self.assertNotIn(invite, str(before))
        self.assertEqual(self.status(), "invited")
        self.denied(self.accounts.sign_in, LOGIN, PERSONAL)
        commit = self.store.commit

        def pinned(*args, **kwargs):
            self.assertTrue(self.factor)
            return commit(*args, **kwargs)

        with patch.object(self.store, "commit", side_effect=pinned):
            self.assertEqual(self.activate(invite), {"reference": REFERENCE, "status": "activated"})
        self.assertFalse(self.factor)
        self.assertEqual(self.status(), "activated")
        _, state = self.store.load()
        self.assertEqual(state["sessions"], before["sessions"])
        self.assertEqual(state["grants"], {**before["grants"], actor: []})
        self.assertEqual(state["local_accounts"][self.creator], before["local_accounts"][self.creator])
        self.assertEqual(set(state["local_accounts"][actor]),
                         {"login", "display_name", "password", "activation_factor"})
        self.assertNotIn(REFERENCE, state["pending_user_creations"])
        self.assertNotIn(PERSONAL, str(state))
        self.assertNotIn("first_activations", _authority(state))
        self.denied(self.activate, invite)
        self.denied(self.flow.inspect, REFERENCE, invite)
        self.denied(self.accounts.sign_in, LOGIN, PERSONAL)
        self.denied(self.accounts.link_os, LOGIN, PERSONAL)
        self.denied(self.rights.issue, actor)
        for proof in (None, (FACTOR, 5), (FACTOR, True), ("3" * 32, 6)):
            with self.assertRaises(PermissionError):
                self.rights._issue_session(state, actor, verified_factor=proof)
        version, state = self.store.load()
        self.rights._issue_session(state, actor, verified_factor=(FACTOR, 6))
        self.store.commit(version, state)
        with self.assertRaises(PermissionError):
            self.rights._issue_session(self.store.load()[1], actor, verified_factor=(FACTOR, 6))
        proof = self.confirm()
        self.denied(self.accounts.prepare_user_account, self.token, SCOPE, "test-other", NAME,
                    reference=REFERENCE, confirmation=proof)

    def test_missing_proof_wrong_binding_and_replacement(self):
        proof = self.confirm()
        opts = dict(reference=REFERENCE, confirmation=proof, expires_at=150)
        for params in ((*self.params[:-1], "Different"), (self.token, "west", LOGIN, NAME)):
            self.denied(self.flow.issue, *params, **opts)
        self.denied(FirstActivation(self.accounts).issue, *self.params, **opts)
        for overrides in ({"reference": "3" * 32}, {"confirmation": None},
                          {"expires_at": self.now}, {"expires_at": float("inf")}, {"expires_at": 99999}):
            self.denied(self.flow.issue, *self.params, **{**opts, **overrides})
        old = self.flow.issue(*self.params, **opts)
        self.denied(self.flow.issue, *self.params, **opts)
        new = self.issue()
        self.denied(self.activate, old)
        self.assertEqual(self.flow.revoke(*self.params, reference=REFERENCE,
                                          confirmation=self.confirm())["status"], "revoked")
        self.denied(self.activate, new)
        self.assertEqual(self.status(), "revoked")
        third = self.issue()
        self.now += 80
        self.assertEqual(self.status(), "expired")
        self.denied(self.activate, third)

    def test_withdrawal_survives_regrant_and_race(self):
        invite = self.issue()

        def withdraw(proof):
            self.accounts.set_user_creation(self.creator, SCOPE, enabled=False)
            self.accounts.set_user_creation(self.creator, SCOPE, enabled=True)
            return proof

        self.change_proof = withdraw
        with self.assertRaises(PermissionError):
            self.activate(invite)
        self.assertEqual(self.status(), "revoked")
        self.denied(self.activate, invite)

    def test_factor_mismatch_and_unavailable_are_neutral(self):
        invite = self.issue()
        message = self.denied(self.activate, "x" * 43)
        self.assertEqual(self.denied(self.flow.activate, REFERENCE, invite, PERSONAL, "wrong"), message)
        self.assertEqual(self.denied(FirstActivation(self.accounts).activate,
                                     REFERENCE, invite, PERSONAL, "test-verified"), message)
        for change in (lambda p: replace(p, sequence=True), lambda p: replace(p, expires_at=self.now),
                       lambda p: replace(p, challenge=replace(p.challenge, actor="other"))):
            self.change_proof = change
            self.assertEqual(self.denied(self.activate, invite), message)

    def test_commit_time_limits_on_admin_and_personal_proof(self):
        commit = self.store.commit
        proof = self.confirm()
        self.admin_end = self.now + 1

        def expire(*args, **kwargs):
            self.assertTrue(self.admin or self.factor)
            self.now = kwargs["valid_during"][1]
            return commit(*args, **kwargs)

        with patch.object(self.store, "commit", side_effect=expire):
            self.denied(self.flow.issue, *self.params, reference=REFERENCE,
                        confirmation=proof, expires_at=150)
        self.assertEqual(self.now, 101)
        self.admin_end = 300
        invite = self.issue()
        with patch.object(self.store, "commit", side_effect=expire):
            self.denied(self.activate, invite)
        self.assertEqual(self.now, 111)
        self.assertEqual(self.status(), "invited")

    def test_lost_acknowledgements_are_resolved_without_replaying(self):
        commit = self.store.commit

        def lose(*args, **kwargs):
            commit(*args, **kwargs)
            raise RuntimeError("test acknowledgement lost")

        proof = self.confirm()
        with patch.object(self.store, "commit", side_effect=lose) as writes:
            with self.assertRaises(UserCreationWriteUnconfirmed):
                self.flow.issue(*self.params, reference=REFERENCE, confirmation=proof, expires_at=150)
            self.assertEqual(writes.call_count, 1)
        self.assertEqual(self.status(), "invited")
        invite = self.issue()
        with patch.object(self.store, "commit", side_effect=lose) as writes:
            with self.assertRaises(UserCreationWriteUnconfirmed):
                self.activate(invite)
            self.assertEqual(writes.call_count, 1)
        self.assertEqual(self.status(), "activated")
        self.denied(self.activate, invite)
        self.assertEqual(len(self.store.load()[1]["local_accounts"]), 2)

    def test_interleaved_activation_has_one_winner_and_one_receipt(self):
        invite = self.issue()
        commit = self.store.commit
        winner = []

        def race(version, state, **kwargs):
            with patch.object(self.store, "commit", side_effect=commit):
                winner.append(self.activate(invite))
            return commit(version, state, **kwargs)

        with patch.object(self.store, "commit", side_effect=race):
            with self.assertRaises(PermissionError):
                self.activate(invite)
        self.assertEqual(winner, [{"reference": REFERENCE, "status": "activated"}])
        self.assertEqual(self.status(), "activated")
        self.assertEqual(len(self.store.load()[1]["local_accounts"]), 2)

    def test_portable_rights_retain_factor_requirement_without_credentials(self):
        from pathlib import Path
        from secrets import token_bytes
        from tempfile import TemporaryDirectory
        from craft_app.service import RecoveryControl, _fingerprint
        from craft_app.store import dump_snapshot

        legacy = _authority(self.store.load()[1])
        self.assertNotIn("factor_required", legacy)
        invite = self.issue()
        _, actor = self.flow.inspect(REFERENCE, invite)
        self.activate(invite)
        self.rights.change(actor, ["test-document"])
        portable = _authority(self.store.load()[1])
        self.assertEqual(portable["factor_required"], [actor])
        self.assertFalse({"sessions", "local_accounts", "first_activations"} & portable.keys())
        self.assertNotIn(FACTOR, str(portable))
        for rights in (legacy, portable):
            with TemporaryDirectory() as root:
                record = {"format": "recovery-1", "rights": rights}
                key = token_bytes(32)
                dump_snapshot(Path(root), record, key)
                control = RecoveryControl(Path(root), key, _fingerprint(record))
                target = Rights(Store())
                target.recover(control)
                self.assertEqual(target.store.load()[1], rights)
                self.assertTrue(target.issue(self.creator))
                if actor in rights["grants"]:
                    self.denied(target.issue, actor)
                    with self.assertRaises(PermissionError):
                        target._issue_session(target.store.load()[1], actor, verified_factor=(FACTOR, 6))
                    self.assertEqual(_authority(target.store.load()[1]), rights)

    def test_exit_failure_after_replacement_and_activation_preserves_unknown_outcome(self):
        @contextmanager
        def broken(pin):
            try:
                with pin as value:
                    yield value
            finally:
                raise RuntimeError("private cleanup details")

        old = self.issue()
        prior = self.flow.status(*self.params, reference=REFERENCE)["revision"]
        replacement = "a" * 32
        flow = FirstActivation(self.accounts, pin_admin=lambda token: broken(self.pin_admin(token)),
                               pin_factor=lambda *args: broken(self.pin_factor(*args)))
        with self.assertRaises(UserCreationWriteUnconfirmed):
            flow.issue(*self.params, reference=REFERENCE, confirmation=self.confirm(),
                       expires_at=150, revision=replacement, previous_revision=prior)
        self.assertEqual(self.flow.status(*self.params, reference=REFERENCE)["revision"], replacement)
        self.denied(self.activate, old)
        self.denied(self.flow.revoke, *self.params, reference=REFERENCE,
                    confirmation=self.confirm(), previous_revision=prior)
        self.denied(self.flow.issue, *self.params, reference=REFERENCE, confirmation=self.confirm(),
                    expires_at=150, revision="b" * 32, previous_revision=None)
        self.denied(flow.status, *self.params, reference=REFERENCE)
        invite = self.flow.issue(*self.params, reference=REFERENCE, confirmation=self.confirm(),
                                 expires_at=150, previous_revision=replacement)
        commit = self.store.commit

        def lose(*args, **kwargs):
            commit(*args, **kwargs)
            raise RuntimeError("test acknowledgement lost")

        with patch.object(self.store, "commit", side_effect=lose) as writes:
            with self.assertRaises(UserCreationWriteUnconfirmed):
                flow.activate(REFERENCE, invite, PERSONAL, "test-verified")
            self.assertEqual(writes.call_count, 1)
        self.assertEqual(self.status(), "activated")

    def test_factor_pin_cleanup_after_confirmed_write_and_explicit_scope(self):
        invite = self.issue()
        info = self.flow.inspect(REFERENCE, invite, scope=SCOPE, include_login=True)
        self.assertEqual(info, (*self.flow.inspect(REFERENCE, invite), LOGIN))
        self.denied(self.flow.inspect, REFERENCE, invite, scope="other", include_login=True)
        self.denied(self.flow.activate, REFERENCE, invite, PERSONAL, "test-verified", scope="other")

        @contextmanager
        def broken(*args):
            with self.pin_factor(*args) as proof:
                yield proof
            raise RuntimeError("private cleanup details")

        flow = FirstActivation(self.accounts, pin_factor=broken)
        with self.assertRaises(UserCreationWriteUnconfirmed):
            flow.activate(REFERENCE, invite, PERSONAL, "test-verified", scope=SCOPE)
        self.assertEqual(self.status(), "activated")
        self.denied(self.activate, invite)

    def test_legacy_invitation_has_stable_private_revision_for_replacement(self):
        old = self.issue()
        version, state = self.store.load()
        record = state["first_activations"][REFERENCE]
        del record["revision"]
        self.store.commit(version, state)
        result = self.flow.status(*self.params, reference=REFERENCE)
        self.assertNotEqual(result["revision"], record["actor"])
        self.assertEqual(self.flow.status(*self.params, reference=REFERENCE), result)
        self.flow.issue(*self.params, reference=REFERENCE, confirmation=self.confirm(),
                        expires_at=150, previous_revision=result["revision"])
        self.denied(self.activate, old)
