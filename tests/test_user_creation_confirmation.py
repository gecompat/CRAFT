"""Exercise the product confirmation contract with a synthetic factor adapter."""

from dataclasses import replace
from secrets import token_bytes
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.hashes import SHA1
from cryptography.hazmat.primitives.twofactor.totp import TOTP

from craft_app.accounts import LocalAccounts, UserCreationWriteNotApplied, UserCreationWriteUnconfirmed
from craft_app.creation_confirmation import VerifiedFactorEvent
from craft_app.service import Rights, _authority, digest
from craft_app.store import CommitNotApplied, CommitOutcomeUnknown, Store


PASSWORD = "Synthetic example passphrase"
FACTOR = "synthetic-account-factor"
SCOPE = "synthetic-east"
DENIED = "User creation was not authorized. Check the session and creation permission."


class SyntheticFactorVerifier:
    """Use a real TOTP check with a test-only enrolled factor."""

    def __init__(self, clock, actor):
        self.clock = clock
        self.actor = actor
        self.totp = TOTP(token_bytes(20), 6, SHA1(), 30)

    def code(self):
        return self.totp.generate(self.clock())

    def __call__(self, challenge, response):
        binding = challenge.binding
        if (binding.actor, binding.factor, binding.action) != (self.actor, FACTOR, "users:create"):
            raise PermissionError()
        now = self.clock()
        self.totp.verify(response, now)
        return VerifiedFactorEvent(challenge, int(now) // 30, now + 15)


def prepare(_version, proposed, issuer, actor):
    proposed["synthetic_creation_marker"] = [issuer, actor]
    return issuer, actor


class UserCreationConfirmationTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.now = 120.0
        clock = patch.object(self.store, "now", side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.rights = Rights(self.store)
        accounts = LocalAccounts(self.rights)
        self.actor = accounts.provision("test-creator", "Synthetic creator", PASSWORD)
        self.token = accounts.sign_in("test-creator", PASSWORD)
        self.verifier = SyntheticFactorVerifier(self.store.now, self.actor)
        self.accounts = LocalAccounts(self.rights, verify_user_creation_factor=self.verifier)
        self.accounts.set_user_creation(self.actor, SCOPE, enabled=True)
        self.accounts.set_user_creation_factor(self.actor, FACTOR, enabled=True)

    def confirm(self, token=None, *, accounts=None):
        accounts = accounts if accounts is not None else self.accounts
        return accounts.confirm_user_creation(token or self.token, SCOPE, PASSWORD, self.verifier.code())

    def deny(self, fn, *, store=None):
        store = self.store if store is None else store
        before = store.load()
        with self.assertRaises(PermissionError) as raised:
            fn()
        self.assertEqual(str(raised.exception), DENIED)
        self.assertEqual(store.load(), before)

    def test_requires_factor_provider_password_known_factor_and_current_role(self):
        missing = LocalAccounts(self.rights)
        self.deny(lambda: self.confirm(accounts=missing))
        self.deny(lambda: self.accounts._commit_user_creation(self.token, SCOPE, prepare))
        code = self.verifier.code()
        wrong_code = b"000000" if code != b"000000" else b"111111"
        self.deny(lambda: self.accounts.confirm_user_creation(self.token, SCOPE, PASSWORD, wrong_code))
        self.deny(lambda: self.accounts.confirm_user_creation(self.token, SCOPE, "Wrong sample password", code))
        self.accounts.set_user_creation(self.actor, SCOPE, enabled=False)
        self.deny(self.confirm)
        self.accounts.set_user_creation(self.actor, SCOPE, enabled=True)
        self.accounts.set_user_creation_factor(self.actor, FACTOR, enabled=False)
        self.deny(self.confirm)

    def test_verifier_proof_matches_the_live_challenge_and_errors_are_neutral(self):
        def incorrect_challenge(challenge, response):
            event = self.verifier(challenge, response)
            return replace(event, challenge=replace(challenge, nonce="synthetic-other-event"))

        def foreign_action(challenge, response):
            event = self.verifier(challenge, response)
            binding = challenge.binding._replace(action="admin:confirm")
            return replace(event, challenge=replace(challenge, binding=binding))

        def unavailable(_challenge, _response):
            raise RuntimeError("Private synthetic diagnostic")

        for verify in (incorrect_challenge, foreign_action, unavailable, lambda *_: None):
            with self.subTest(verify=verify):
                accounts = LocalAccounts(self.rights, verify_user_creation_factor=verify)
                self.deny(lambda: self.confirm(accounts=accounts))

    def test_issued_confirmation_is_scoped_and_consumed_once_across_clients(self):
        sibling = self.accounts.sign_in("test-creator", PASSWORD)
        self.accounts.set_user_creation(self.actor, "synthetic-west", enabled=True)
        proof = self.confirm()
        version, state = self.store.load()
        self.assertNotIn(proof, repr(state))
        self.assertNotIn("user_creation_factors", _authority(state))
        self.deny(lambda: self.confirm(sibling))  # The same verified factor event cannot issue again.
        self.deny(lambda: self.accounts._commit_user_creation(sibling, SCOPE, prepare, confirmation=proof))
        self.deny(lambda: self.accounts._commit_user_creation(self.token, "synthetic-west", prepare,
                                                              confirmation=proof))
        reopened = LocalAccounts(Rights(self.store))
        result = reopened._commit_user_creation(self.token, SCOPE, prepare, confirmation=proof)
        self.assertEqual(result, (state["issuer"], self.actor))
        self.assertEqual(self.store.load()[0], version + 1)
        self.assertEqual(self.rights.check(self.token), set())
        self.deny(lambda: reopened._commit_user_creation(self.token, SCOPE, prepare, confirmation=proof))

    def test_expiry_at_the_store_write_prevents_consumption_and_publication(self):
        proof = self.confirm()
        commit = self.store.commit

        def expire(version, state, *, valid_during):
            self.assertEqual(valid_during, (120.0, 135.0))
            self.assertIn("synthetic_creation_marker", state)
            self.now = valid_during[1]
            return commit(version, state, valid_during=valid_during)

        with patch.object(self.store, "commit", side_effect=expire) as write:
            self.deny(lambda: self.accounts._commit_user_creation(self.token, SCOPE, prepare, confirmation=proof))
            write.assert_called_once()

    def test_unacknowledged_issuance_reports_uncertainty_without_replaying_factor_event(self):
        commit = self.store.commit
        version_before, _ = self.store.load()

        def lose_reply(version, proposed, *, valid_during):
            commit(version, proposed, valid_during=valid_during)
            raise RuntimeError("Stale generation")

        with patch.object(self.store, "commit", side_effect=lose_reply) as write:
            with self.assertRaisesRegex(UserCreationWriteUnconfirmed, "may have been saved") as raised:
                self.confirm()
            write.assert_called_once()
        self.assertNotIn("Stale generation", str(raised.exception))
        version, state = self.store.load()
        self.assertEqual(version, version_before + 1)
        ticket = state["sessions"][digest(self.token.encode())]
        self.assertEqual(ticket["user_creation_confirmation"]["event"], 4)
        self.assertEqual(state["user_creation_factors"][self.actor]["last_event"], 4)
        self.deny(self.confirm)

    def test_unacknowledged_consumption_does_not_repeat_the_prepared_write(self):
        proof = self.confirm()
        commit = self.store.commit
        version_before, state_before = self.store.load()
        prepared = []

        def prepare_once(version, proposed, issuer, actor):
            prepared.append(version)
            return prepare(version, proposed, issuer, actor)

        def lose_reply(version, proposed, *, valid_during):
            commit(version, proposed, valid_during=valid_during)
            raise CommitOutcomeUnknown("Synthetic private failure")

        def publish():
            return self.accounts._commit_user_creation(self.token, SCOPE, prepare_once, confirmation=proof)

        with patch.object(self.store, "commit", side_effect=lose_reply) as write:
            with self.assertRaisesRegex(UserCreationWriteUnconfirmed, "may have been saved") as raised:
                publish()
            write.assert_called_once()
        self.assertNotIn("Synthetic private failure", str(raised.exception))
        version, state = self.store.load()
        self.assertEqual(version, version_before + 1)
        self.assertEqual(state["synthetic_creation_marker"], [state_before["issuer"], self.actor])
        self.assertNotIn("user_creation_confirmation", state["sessions"][digest(self.token.encode())])
        self.deny(publish)
        self.assertEqual(prepared, [version_before])

    def test_confirmed_rollback_leaves_the_proof_available_for_an_explicit_new_attempt(self):
        proof = self.confirm()
        before = self.store.load()

        def publish():
            return self.accounts._commit_user_creation(self.token, SCOPE, prepare, confirmation=proof)

        with patch.object(self.store, "commit", side_effect=CommitNotApplied("Synthetic rolled-back write")) as write:
            with self.assertRaisesRegex(UserCreationWriteNotApplied, "was not saved"):
                publish()
            write.assert_called_once()
        self.assertEqual(self.store.load(), before)
        self.assertEqual(publish(), (before[1]["issuer"], self.actor))
        self.assertEqual(self.store.load()[0], before[0] + 1)

    def test_actual_generation_conflict_reprepares_without_losing_the_independent_write(self):
        proof = self.confirm()
        commit = self.store.commit
        before_version, before_state = self.store.load()

        def compete_once(version, proposed, *, valid_during):
            if version == before_version:
                current_version, current = self.store.load()
                current["synthetic_independent_marker"] = True
                commit(current_version, current)
            return commit(version, proposed, valid_during=valid_during)

        with patch.object(self.store, "commit", side_effect=compete_once) as write:
            result = self.accounts._commit_user_creation(self.token, SCOPE, prepare, confirmation=proof)
            self.assertEqual([attempt.args[0] for attempt in write.call_args_list],
                             [before_version, before_version + 1])
        self.assertEqual(result, (before_state["issuer"], self.actor))
        version, state = self.store.load()
        self.assertEqual(version, before_version + 2)
        self.assertTrue(state["synthetic_independent_marker"])
        self.assertEqual(state["synthetic_creation_marker"], list(result))
        self.assertNotIn("user_creation_confirmation", state["sessions"][digest(self.token.encode())])

    def test_factor_retired_during_verification_prevents_issuance(self):
        def retire(challenge, response):
            event = self.verifier(challenge, response)
            self.accounts.set_user_creation_factor(self.actor, FACTOR, enabled=False)
            return event

        before = self.store.load()
        accounts = LocalAccounts(self.rights, verify_user_creation_factor=retire)
        with self.assertRaises(PermissionError) as raised:
            self.confirm(accounts=accounts)
        self.assertEqual(str(raised.exception), DENIED)
        version, state = self.store.load()
        self.assertEqual(version, before[0] + 1)
        self.assertEqual(state["sessions"], before[1]["sessions"])
        self.assertFalse(state["user_creation_factors"][self.actor]["active"])

    def test_revocation_beats_prepared_mutation_and_binding_cannot_be_reactivated(self):
        proof = self.confirm()
        commit = self.store.commit
        revoked = []

        def retire_first(version, proposed, *, valid_during=None):
            if valid_during is None:
                return commit(version, proposed)
            self.accounts.set_user_creation_factor(self.actor, FACTOR, enabled=False)
            revoked.append(self.store.load())
            return commit(version, proposed, valid_during=valid_during)

        with patch.object(self.store, "commit", side_effect=retire_first):
            with self.assertRaises(PermissionError) as raised:
                self.accounts._commit_user_creation(self.token, SCOPE, prepare, confirmation=proof)
        self.assertEqual(str(raised.exception), DENIED)
        self.assertEqual(self.store.load(), revoked[0])
        self.assertNotIn("synthetic_creation_marker", revoked[0][1])
        self.assertEqual(self.rights.check(self.token), set())
        with self.assertRaises(PermissionError):
            self.accounts.set_user_creation_factor(self.actor, FACTOR, enabled=True)

    def test_cancellation_of_an_older_confirmation_does_not_cancel_its_replacement(self):
        old_proof = self.confirm()
        self.now += 30
        current = self.confirm()
        self.accounts.revoke_user_creation_confirmation(self.token, old_proof)
        self.assertEqual(self.accounts._commit_user_creation(self.token, SCOPE, prepare, confirmation=current)[1],
                         self.actor)
        self.now += 30
        current = self.confirm()
        self.accounts.revoke_user_creation_confirmation(self.token, current)
        self.deny(lambda: self.accounts._commit_user_creation(self.token, SCOPE, prepare, confirmation=current))
        _, state = self.store.load()
        self.assertNotIn("user_creation_confirmation", state["sessions"][digest(self.token.encode())])
