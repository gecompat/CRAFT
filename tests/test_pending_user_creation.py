"""Check pending account reservations through the real one-use confirmation path."""

import unittest
from unittest.mock import patch

from craft_app.accounts import LocalAccounts
from craft_app.creation_confirmation import VerifiedFactorEvent
from craft_app.service import Rights, _authority, digest
from craft_app.store import Store


PASSWORD = "Synthetic example passphrase"
SCOPE = "synthetic-east"
LOGIN = "TEST-New"
DISPLAY = "Synthetic New Account"
REFERENCE = "1" * 32
DENIED = "User creation was not authorized. Check the session and creation permission."


class PendingUserCreationTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.now = 120.0
        clock = patch.object(self.store, "now", side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.rights = Rights(self.store)
        self.accounts = LocalAccounts(self.rights, verify_user_creation_factor=self.verify_factor)
        self.actor = self.accounts.provision("test-creator", "Synthetic Creator", PASSWORD)
        self.token = self.accounts.sign_in("test-creator", PASSWORD)
        self.accounts.set_user_creation(self.actor, SCOPE, enabled=True)
        self.accounts.set_user_creation_factor(self.actor, "synthetic-factor", enabled=True)

    def verify_factor(self, challenge, response):
        self.assertEqual(response, "synthetic verified factor response")
        return VerifiedFactorEvent(challenge, int(self.now), self.now + 15)

    def confirm(self):
        return self.accounts.confirm_user_creation(self.token, SCOPE, PASSWORD,
                                                   "synthetic verified factor response")

    def prepare(self, proof=None, *, reference=REFERENCE, login=LOGIN, display=DISPLAY,
                scope=SCOPE, token=None, accounts=None):
        accounts = self.accounts if accounts is None else accounts
        token = self.token if token is None else token
        return accounts.prepare_user_account(token, scope, login, display,
                                             reference=reference, confirmation=proof)

    def deny(self, *args, **kwargs):
        before = self.store.load()
        with self.assertRaises(PermissionError) as raised:
            self.prepare(*args, **kwargs)
        self.assertEqual(str(raised.exception), DENIED)
        self.assertEqual(self.store.load(), before)

    def test_preparation_does_not_create_a_login_or_grants_and_receipt_reopens(self):
        proof = self.confirm()
        generation, before = self.store.load()
        self.assertNotIn("pending_user_creations", before)
        expected = {"reference": REFERENCE, "status": "pending"}
        self.assertEqual(self.prepare(proof), expected)
        committed, after = self.store.load()
        self.assertEqual(committed, generation + 1)
        self.assertEqual(after["pending_user_creations"], {
            REFERENCE: {"issuer": before["issuer"], "actor": self.actor, "scope": SCOPE,
                        "login": LOGIN.lower(), "display_name": DISPLAY},
        })
        self.assertNotIn("pending_user_creations", _authority(after))
        self.assertEqual(after["local_accounts"], before["local_accounts"])
        self.assertEqual(after["grants"], before["grants"])
        self.assertEqual(after["revision"], before["revision"])
        ticket = before["sessions"][digest(self.token.encode())]
        del ticket["user_creation_confirmation"]
        self.assertEqual(after["sessions"], before["sessions"])
        self.deny(proof, reference="2" * 32, login="other-test")
        with self.assertRaisesRegex(PermissionError, "Local sign-in denied"):
            self.accounts.sign_in(LOGIN, PASSWORD)

        # A fresh session of the same stable account can read the exact receipt.
        self.rights.sign_out(self.token)
        self.deny()
        reopened = LocalAccounts(Rights(self.store))
        token = reopened.sign_in("test-creator", PASSWORD)
        same = self.store.load()
        self.assertEqual(self.prepare(accounts=reopened, token=token, login="test-new"), expected)
        self.assertEqual(self.store.load(), same)

    def test_validated_inputs_and_confirmation_are_bound_to_the_exact_scope(self):
        self.accounts.set_user_creation(self.actor, "synthetic-west", enabled=True)
        proof = self.confirm()
        for invalid in ({"login": ""}, {"login": "A" * 65}, {"login": "Lógin"},
                        {"display": " x"}, {"display": "x\n"}, {"display": "x" * 129},
                        {"reference": "F" * 32}, {"reference": "1" * 31}, {"reference": None},
                        {"scope": "*"}, {"scope": "Synthetic-east"}, {"scope": "synthetic-west"}):
            with self.subTest(invalid=invalid):
                self.deny(proof, **invalid)
        self.deny()
        self.assertEqual(self.prepare(proof, login="A" * 64, display="x" * 128)["status"], "pending")

    def test_receipt_requires_same_issuer_actor_scope_and_inputs_with_current_grant(self):
        other = self.accounts.provision("test-other", "Synthetic Other", PASSWORD)
        other_token = self.accounts.sign_in("test-other", PASSWORD)
        self.accounts.set_user_creation(other, SCOPE, enabled=True)
        self.accounts.set_user_creation(self.actor, "synthetic-west", enabled=True)
        self.prepare(self.confirm())
        for mismatched in ({"display": "Different name"}, {"login": "other-test"},
                           {"scope": "synthetic-west"}, {"token": other_token},
                           {"token": "invalid synthetic token"}, {"reference": "2" * 32}):
            with self.subTest(mismatched=mismatched):
                self.deny(**mismatched)

        # The same actor and session in an authority with another issuer cannot use the receipt.
        _, copied = self.store.load()
        copied["issuer"] = "synthetic-other-issuer"
        foreign = Store()
        foreign.commit(0, copied)
        with patch.object(foreign, "now", return_value=self.now):
            self.deny(accounts=LocalAccounts(Rights(foreign)))
        self.assertEqual(foreign.load(), (1, copied))

        self.accounts.set_user_creation(self.actor, SCOPE, enabled=False)
        self.deny()

    def test_proof_deadline_and_grant_withdrawal_prevent_the_write(self):
        proof = self.confirm()
        commit = self.store.commit

        def expire(version, state, *, valid_during):
            self.assertIn(REFERENCE, state["pending_user_creations"])
            self.now = valid_during[1]
            return commit(version, state, valid_during=valid_during)

        with patch.object(self.store, "commit", side_effect=expire) as write:
            self.deny(proof)
            write.assert_called_once()

        proof = self.confirm()
        revoked = []

        def withdraw(version, state, *, valid_during=None):
            if valid_during is not None:
                self.accounts.set_user_creation(self.actor, SCOPE, enabled=False)
                revoked.append(self.store.load())
            return commit(version, state, valid_during=valid_during)

        with patch.object(self.store, "commit", side_effect=withdraw):
            with self.assertRaisesRegex(PermissionError, DENIED):
                self.prepare(proof)
        self.assertEqual(self.store.load(), revoked[0])
        self.assertNotIn("pending_user_creations", revoked[0][1])

    def test_lost_write_acknowledgement_recovers_only_the_exact_committed_receipt(self):
        proof = self.confirm()
        commit = self.store.commit
        expected = {"reference": REFERENCE, "status": "pending"}

        def commit_without_receipt(version, state, *, valid_during):
            commit(version, state, valid_during=valid_during)
            raise RuntimeError("Synthetic lost acknowledgement")

        with patch.object(self.store, "commit", side_effect=commit_without_receipt) as write:
            self.assertEqual(self.prepare(proof), expected)
            write.assert_called_once()
        self.assertEqual(self.prepare(), expected)

    def test_unresolved_write_error_is_preserved_and_status_never_retries_the_write(self):
        proof = self.confirm()
        before = self.store.load()
        error = RuntimeError("Synthetic unconfirmed write")
        with patch.object(self.accounts, "_commit_user_creation", side_effect=error) as write:
            with self.assertRaises(RuntimeError) as raised:
                self.prepare(proof)
            self.assertIs(raised.exception, error)
            self.deny()
            write.assert_called_once()
        self.assertEqual(self.store.load(), before)

    def test_current_grant_is_checked_again_after_a_committed_preparation(self):
        proof = self.confirm()
        commit = self.store.commit

        def commit_then_withdraw(version, state, *, valid_during=None):
            if valid_during is None:
                return commit(version, state)
            result = commit(version, state, valid_during=valid_during)
            self.accounts.set_user_creation(self.actor, SCOPE, enabled=False)
            return result

        with patch.object(self.store, "commit", side_effect=commit_then_withdraw):
            with self.assertRaisesRegex(PermissionError, DENIED):
                self.prepare(proof)
        self.assertIn(REFERENCE, self.store.load()[1]["pending_user_creations"])
        self.deny()

    def test_provision_and_pending_reservation_compete_in_the_same_cas(self):
        proof = self.confirm()
        commit = self.store.commit

        def provision_first(version, state, *, valid_during=None):
            if valid_during is None:
                return commit(version, state)
            self.accounts.provision(LOGIN, DISPLAY, PASSWORD)
            return commit(version, state, valid_during=valid_during)

        with patch.object(self.store, "commit", side_effect=provision_first):
            with self.assertRaisesRegex(PermissionError, DENIED):
                self.prepare(proof)
        self.assertNotIn("pending_user_creations", self.store.load()[1])

        def reserve_first(version, state, *, valid_during=None):
            if valid_during is not None:
                return commit(version, state, valid_during=valid_during)
            self.prepare(proof, login="held-test")
            return commit(version, state)

        with patch.object(self.store, "commit", side_effect=reserve_first):
            with self.assertRaisesRegex(ValueError, "Local account already exists"):
                self.accounts.provision("HELD-TEST", DISPLAY, PASSWORD)
        self.assertEqual(self.prepare(login="held-test")["reference"], REFERENCE)
        self.now += 1
        second = self.confirm()
        self.deny(second, reference="2" * 32, login="Held-Test")
        self.deny(second, reference="2" * 32, login=LOGIN)
        self.deny(second, login="third-test")


if __name__ == "__main__":
    unittest.main()
