"""Exercise the local user creation grant and commit guard with synthetic accounts."""

from concurrent.futures import ThreadPoolExecutor
from threading import Event
import unittest
from unittest.mock import patch

from craft_app.accounts import LocalAccounts
from craft_app.service import Rights, _authority
from craft_app.store import Store


_PASSWORD = "Synthetic example passphrase"
_DENIED = "User creation was not authorized. Check the session and creation permission."


class UserCreationAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.now = 100.0
        clock = patch.object(self.store, "now", side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.rights = Rights(self.store)
        self.accounts = LocalAccounts(self.rights)
        self.admin = self.accounts.provision("test-admin", "Setup operator", _PASSWORD, first=True)
        self.creator = self.accounts.provision("test-creator", "User operator", _PASSWORD)
        self.token = self.accounts.sign_in("TEST-CREATOR", _PASSWORD)

    @staticmethod
    def prepare(_version, proposed, issuer, actor):
        proposed["test_only_prepared"] = [issuer, actor]
        return issuer, actor

    def commit_scoped(self, token, scope, prepare=None, *, accounts=None):
        # Isolate the preexisting role and session checks from the factor contract.
        accounts = self.accounts if accounts is None else accounts
        prepare = self.prepare if prepare is None else prepare
        return accounts._write_user_creation(accounts._prepare_user_creation(token, scope, prepare))

    def assert_denied(self, token, scope, *, accounts=None):
        accounts = self.accounts if accounts is None else accounts
        before = accounts._rights.store.load()
        with self.assertRaises(PermissionError) as raised:
            self.commit_scoped(token, scope, accounts=accounts)
        self.assertEqual(str(raised.exception), _DENIED)
        self.assertEqual(accounts._rights.store.load(), before)

    def test_exact_scope_grant_uses_stable_identity_and_grants_no_content_access(self):
        admin_token = self.accounts.sign_in("test-admin", _PASSWORD)
        self.rights.change(self.admin, ["east"])
        self.assert_denied(admin_token, "east")
        self.assert_denied(self.token, "east")
        snapshot = self.store.load()
        with self.assertRaises(PermissionError):
            self.accounts.set_user_creation("test-creator", "east", enabled=True)
        with self.assertRaises(ValueError):
            self.accounts.set_user_creation(self.creator, "*", enabled=True)
        self.assertEqual(self.store.load(), snapshot)

        self.accounts.set_user_creation(self.creator, "east", enabled=True)
        self.accounts.set_user_creation(self.admin, "west", enabled=True)
        self.assert_denied(self.token, "west")
        self.assert_denied(self.token, "East")
        self.assert_denied(admin_token, "east")
        self.assert_denied("synthetic invalid token", "east")
        issuer = self.store.load()[1]["issuer"]
        self.assertEqual(self.commit_scoped(self.token, "east"),
                         (issuer, self.creator))
        self.assertEqual(self.rights.check(self.token), set())
        self.assertEqual(self.rights.check(admin_token), {"east"})

        self.accounts.set_user_creation(self.creator, "east", enabled=False)
        self.assert_denied(self.token, "east")
        self.assertEqual(self.commit_scoped(admin_token, "west"),
                         (issuer, self.admin))
        self.rights.sign_out(admin_token)
        self.assert_denied(admin_token, "west")

    def test_checks_grant_dates_and_account_window_each_time(self):
        self.accounts.set_user_creation(self.creator, "east", enabled=True,
                                        valid_from=110.0, valid_until=120.0)
        self.assert_denied(self.token, "east")
        self.now = 110.0
        self.commit_scoped(self.token, "east")
        self.rights.policy(self.creator, valid_until=115.0)
        self.now = 115.0
        self.assert_denied(self.token, "east")
        self.rights.policy(self.creator)
        self.now = 119.0

        def finish_after_expiry(version, proposed, issuer, actor):
            self.prepare(version, proposed, issuer, actor)
            self.now = 120.0

        before = self.store.load()
        with self.assertRaises(PermissionError) as raised:
            self.commit_scoped(self.token, "east", finish_after_expiry)
        self.assertEqual(str(raised.exception), _DENIED)
        self.assertEqual(self.store.load(), before)
        self.assert_denied(self.token, "east")

    def test_expiry_after_final_authorization_rejects_the_write_under_the_store_lock(self):
        commit = self.store.commit
        for deadline in (120.0, 130.0, 1000.0):
            with self.subTest(deadline=deadline):
                self.now = deadline - 1
                self.accounts.set_user_creation(self.creator, "east", enabled=True,
                                                valid_until=deadline if deadline == 120.0 else None)
                self.rights.policy(self.creator, valid_until=deadline if deadline == 130.0 else None)
                before = self.store.load()

                def clock_at_write():
                    self.assertTrue(self.store._lock.locked())
                    return deadline

                def commit_at_deadline(version, proposed, *, valid_during):
                    self.assertIn("test_only_prepared", proposed)
                    self.assertEqual(valid_during, (100.0, deadline))
                    with patch.object(self.store, "now", side_effect=clock_at_write) as clock:
                        try:
                            return commit(version, proposed, valid_during=valid_during)
                        finally:
                            clock.assert_called_once_with()

                with patch.object(self.store, "commit", side_effect=commit_at_deadline) as write:
                    with self.assertRaises(PermissionError) as raised:
                        self.commit_scoped(self.token, "east")
                    write.assert_called_once()
                self.assertEqual(str(raised.exception), _DENIED)
                self.assertEqual(self.store.load(), before)

    def test_withdrawal_that_commits_first_rejects_the_in_flight_write(self):
        self.accounts.set_user_creation(self.creator, "east", enabled=True)
        pending, released = Event(), Event()

        def prepare(version, proposed, issuer, actor):
            self.prepare(version, proposed, issuer, actor)
            pending.set()
            if not released.wait(10):
                raise AssertionError("Synthetic update was not released")

        with ThreadPoolExecutor(max_workers=1) as executor:
            result = executor.submit(self.commit_scoped, self.token, "east", prepare)
            try:
                self.assertTrue(pending.wait(10))
                self.accounts.set_user_creation(self.creator, "east", enabled=False)
            finally:
                released.set()
            with self.assertRaises(PermissionError) as raised:
                result.result(timeout=10)
        self.assertEqual(str(raised.exception), _DENIED)
        self.assertNotIn("test_only_prepared", self.store.load()[1])
        self.assertEqual(self.rights.check(self.token), set())

    def test_grant_survives_reopen_but_is_not_restored_by_legacy_authority_recovery(self):
        self.accounts.set_user_creation(self.creator, "east", enabled=True)
        state = self.store.load()[1]
        reopened = Store()
        reopened.commit(0, state)
        with patch.object(reopened, "now", return_value=self.now):
            accounts = LocalAccounts(Rights(reopened))
            token = accounts.sign_in("test-creator", _PASSWORD)
            self.assertEqual(self.commit_scoped(token, "east", accounts=accounts)[1], self.creator)
            accounts.block("test-creator", admin=("test-admin", _PASSWORD))
            self.assert_denied(token, "east", accounts=accounts)
            accounts.set_user_creation(self.creator, "east", enabled=False)
        self.assertNotIn("user_creation_grants", _authority(state))


if __name__ == "__main__":
    unittest.main()
