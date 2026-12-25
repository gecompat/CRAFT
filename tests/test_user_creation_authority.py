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

    def assert_denied(self, token, scope, *, accounts=None):
        accounts = self.accounts if accounts is None else accounts
        before = accounts._rights.store.load()
        with self.assertRaises(PermissionError) as raised:
            accounts._commit_user_creation(token, scope, self.prepare)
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
        self.assertEqual(self.accounts._commit_user_creation(self.token, "east", self.prepare),
                         (issuer, self.creator))
        self.assertEqual(self.rights.check(self.token), set())
        self.assertEqual(self.rights.check(admin_token), {"east"})

        self.accounts.set_user_creation(self.creator, "east", enabled=False)
        self.assert_denied(self.token, "east")
        self.assertEqual(self.accounts._commit_user_creation(admin_token, "west", self.prepare),
                         (issuer, self.admin))
        self.rights.sign_out(admin_token)
        self.assert_denied(admin_token, "west")

    def test_checks_grant_dates_and_account_window_each_time(self):
        self.accounts.set_user_creation(self.creator, "east", enabled=True,
                                        valid_from=110.0, valid_until=120.0)
        self.assert_denied(self.token, "east")
        self.now = 110.0
        self.accounts._commit_user_creation(self.token, "east", self.prepare)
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
            self.accounts._commit_user_creation(self.token, "east", finish_after_expiry)
        self.assertEqual(str(raised.exception), _DENIED)
        self.assertEqual(self.store.load(), before)
        self.assert_denied(self.token, "east")

    def test_withdrawal_that_commits_first_rejects_the_in_flight_write(self):
        self.accounts.set_user_creation(self.creator, "east", enabled=True)
        pending, released = Event(), Event()

        def prepare(version, proposed, issuer, actor):
            self.prepare(version, proposed, issuer, actor)
            pending.set()
            if not released.wait(10):
                raise AssertionError("Synthetic update was not released")

        with ThreadPoolExecutor(max_workers=1) as executor:
            result = executor.submit(self.accounts._commit_user_creation, self.token, "east", prepare)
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
            self.assertEqual(accounts._commit_user_creation(token, "east", self.prepare)[1], self.creator)
            accounts.block("test-creator", admin=("test-admin", _PASSWORD))
            self.assert_denied(token, "east", accounts=accounts)
            accounts.set_user_creation(self.creator, "east", enabled=False)
        self.assertNotIn("user_creation_grants", _authority(state))


if __name__ == "__main__":
    unittest.main()
