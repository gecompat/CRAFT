"""Exercise the protected operator activation with synthetic authority state."""

from contextlib import contextmanager, nullcontext
from dataclasses import replace
import unittest
from unittest.mock import Mock, patch

from craft_app.accounts import LocalAccounts, UserCreationWriteUnconfirmed
from craft_app.activation import VerifiedActivationFactor
from craft_app.operator_activation import OperatorActivationGrant, OperatorFirstActivation
from craft_app.service import Rights
from craft_app.store import CommitOutcomeUnknown, Store


_PASSWORD = "Sample-only recipient passphrase"
_FACTOR = "1" * 32


class OperatorActivationTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.now = 100.0
        self.store.now = lambda: self.now
        self.rights = Rights(self.store)
        self.accounts = LocalAccounts(self.rights)
        self.accounts.provision("test-primary", "Synthetic primary", "Sample-only primary passphrase")
        generation, state = self.store.load()
        self.grant = OperatorActivationGrant(state["issuer"], "2" * 32, "3" * 32, "portal-local", "test-recipient",
                                             "Synthetic recipient", "4" * 64, generation, 99.0, 130.0)
        self.check = Mock(return_value=True)
        self.factor = Mock(side_effect=lambda challenge, response: nullcontext(
            VerifiedActivationFactor(challenge, _FACTOR, 20, self.now + 15)))
        self.pin = Mock(side_effect=lambda _: nullcontext(self.check))
        self.activation = OperatorFirstActivation(self.accounts, pin_operator=self.pin, pin_factor=self.factor)

    def activate(self, grant=None):
        return self.activation.activate(self.grant if grant is None else grant, _PASSWORD, "synthetic factor response")

    def test_exact_terminal_account_is_committed_without_creator_or_session(self):
        self.assertEqual(self.activation.status(self.grant), {"reference": self.grant.reference, "status": "absent"})
        result = self.activate()
        self.assertEqual(result, {"reference": self.grant.reference, "status": "activated"})
        version, state = self.store.load()
        self.assertEqual(version, self.grant.generation + 1)
        self.assertEqual(state["grants"][self.grant.actor], [])
        self.assertEqual(len(state["local_accounts"]), 2)
        account = state["local_accounts"][self.grant.actor]
        self.assertEqual(set(account), {"login", "display_name", "password", "activation_factor"})
        self.assertEqual(account["activation_factor"], {"id": _FACTOR, "last_event": 20})
        self.assertEqual(state["first_activations"][self.grant.reference], {
            "binding": {"issuer": self.grant.issuer, "scope": "portal-local", "login": self.grant.login,
                        "display_name": self.grant.display_name},
            "status": "activated", "actor": self.grant.actor,
            "operator": {"schema": 1, "approval_sha256": self.grant.approval_sha256,
                         "generation": self.grant.generation, "window": [99.0, 130.0], "factor": _FACTOR},
        })
        for field in ("pending_user_creations", "user_creation_grants", "user_creation_factors", "sessions"):
            self.assertNotIn(field, state)
        self.assertEqual(self.activation.status(self.grant), result)
        with self.assertRaises(PermissionError):
            self.accounts.sign_in(self.grant.login, _PASSWORD)
        with self.assertRaises(PermissionError):
            self.activate()
        self.factor.assert_called_once()
        self.assertEqual(self.store.load(), (version, state))

    def test_rejects_an_expired_or_stale_approval_before_factor_enrollment(self):
        state = self.store.load()
        for grant in (replace(self.grant, generation=self.grant.generation + 1),
                      replace(self.grant, issuer="5" * 32), replace(self.grant, valid_until=self.now),
                      replace(self.grant, login="test-primary")):
            with self.subTest(grant=grant), self.assertRaises(PermissionError):
                self.activate(grant)
        self.factor.assert_not_called()
        self.assertEqual(self.store.load(), state)

    def test_factor_proof_and_operator_recheck_are_bound_through_commit(self):
        before = self.store.load()

        @contextmanager
        def incorrect(challenge, _):
            yield VerifiedActivationFactor(replace(challenge, actor="6" * 32), _FACTOR, 20, 120)

        with patch.object(self.activation, "_factor", incorrect), self.assertRaises(PermissionError):
            self.activate()
        self.check.side_effect = (True, False)
        with self.assertRaises(PermissionError):
            self.activate()
        self.assertEqual(self.store.load(), before)

    def test_expires_at_the_actual_write_and_preserves_a_racing_writer(self):
        commit = self.store.commit
        before = self.store.load()

        def late(version, state, *, valid_during):
            self.now = valid_during[1]
            return commit(version, state, valid_during=valid_during)

        with patch.object(self.store, "commit", side_effect=late), self.assertRaises(PermissionError):
            self.activate()
        self.assertEqual(self.store.load(), before)
        self.now = 100.0

        def race(version, state, *, valid_during):
            competitor_version, competitor = self.store.load()
            competitor["synthetic_other_write"] = True
            commit(competitor_version, competitor)
            return commit(version, state, valid_during=valid_during)

        with patch.object(self.store, "commit", side_effect=race), self.assertRaises(PermissionError):
            self.activate()
        state = self.store.load()[1]
        self.assertTrue(state["synthetic_other_write"])
        self.assertNotIn(self.grant.actor, state["local_accounts"])

    def test_uncertain_acknowledgement_is_read_only_and_an_approval_is_used_once(self):
        commit = self.store.commit

        def lost(*args, **kwargs):
            commit(*args, **kwargs)
            raise CommitOutcomeUnknown()

        with patch.object(self.store, "commit", side_effect=lost) as write, self.assertRaises(UserCreationWriteUnconfirmed):
            self.activate()
        write.assert_called_once()
        self.now = 131.0
        self.assertEqual(self.activation.status(self.grant)["status"], "activated")
        with self.assertRaises(PermissionError):
            self.activation.status(replace(self.grant, approval_sha256="7" * 64))
        before = self.store.load()
        with self.assertRaises(PermissionError):
            self.activate(replace(self.grant, reference="8" * 32, actor="9" * 32, login="test-other",
                                  generation=before[0], issued_at=131.0, valid_until=160.0))
        self.factor.assert_called_once()
        self.assertEqual(self.store.load(), before)

    def test_receipt_requires_the_original_factor_and_a_current_account(self):
        self.activate()
        for change in (lambda state: state["local_accounts"][self.grant.actor]["activation_factor"].update(id="6" * 32),
                       lambda state: state.update(blocked_actors=[self.grant.actor]),
                       lambda state: state.update(validity={self.grant.actor: [None, self.now]})):
            version, before = self.store.load()
            _, changed = self.store.load()
            change(changed)
            self.store.commit(version, changed)
            with self.assertRaises(PermissionError):
                self.activation.status(self.grant)
            self.store.commit(version + 1, before)
            self.assertEqual(self.activation.status(self.grant)["status"], "activated")


if __name__ == "__main__":
    unittest.main()
