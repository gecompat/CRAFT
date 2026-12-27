"""Exercise persisted session limits with synthetic accounts and a controlled clock."""

import json
import unittest
from unittest.mock import MagicMock, Mock, patch

from craft_app.accounts import LocalAccounts
from craft_app.authority import SessionPolicy, session_policy, session_window
from craft_app.remembered_browser import RememberedBrowsers
from craft_app.service import Rights, digest
from craft_app.sql_search import admit
from craft_app.store import Store
from craft_app.system_administration import SystemAdministration


_PASSWORD = "Sample-only passphrase"
_SCOPE = "synthetic-administration"


class SessionPolicyTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.now = 100.0
        self.store.now = lambda: self.now
        self.rights = Rights(self.store)
        self.accounts = LocalAccounts(self.rights, verified_os_identity=lambda: ("local", "synthetic"))
        self.actor = self.accounts.provision("test-reader", "Synthetic Reader", _PASSWORD)

    def read_ticket(self, token):
        return self.store.load()[1]["sessions"][digest(token.encode())]

    def test_explicit_issuance_preserves_prior_tickets_and_survives_reopen(self):
        old = self.rights.issue(self.actor)
        policy = SessionPolicy(3600, 7200)
        new = self.rights.issue(self.actor, session_policy=policy)
        self.assertEqual(self.read_ticket(old), {"actor": self.actor, "start": self.now, "last": self.now})
        self.assertEqual(session_policy(self.read_ticket(new)), policy)
        self.assertEqual(self.read_ticket(new)["session_policy"], [3600, 7200])
        self.now = 1000.0
        reopened = Store()
        reopened.commit(0, self.store.load()[1])
        reopened.now = lambda: self.now
        reader = Rights(reopened)
        with self.assertRaises(PermissionError):
            reader.session(old, touch=True)
        self.assertEqual(reader.session(new)[0], self.actor)
        for self.now in (3699.0, 7298.0):
            self.assertEqual(reader.session(new, touch=True)[0], self.actor)
        self.now = 7300.0
        with self.assertRaises(PermissionError):
            reader.session(new, touch=True)
        self.assertEqual(reopened.load()[1]["sessions"][digest(new.encode())]["last"], 7298.0)

    def test_password_and_linked_os_issue_only_explicit_policy(self):
        policy = SessionPolicy(3600, 7200)
        default = self.accounts.sign_in("test-reader", _PASSWORD, session_policy=SessionPolicy())
        local = self.accounts.sign_in("test-reader", _PASSWORD, session_policy=policy)
        self.accounts.link_os("test-reader", _PASSWORD)
        os_login = self.accounts.sign_in_from_os(session_policy=policy)
        self.assertEqual(session_window(self.read_ticket(default)), (1000.0, 28900.0))
        for token in (local, os_login):
            self.assertEqual(session_window(self.read_ticket(token)), (3700.0, 7300.0))
        self.assertNotIn("session_policy", self.read_ticket(default))

    def test_malformed_policy_and_expired_touch_are_denied_without_a_write(self):
        for idle, maximum in ((True, 900), (2, 1), (0, 900), (10.0, 60), (60, 2**31)):
            with self.subTest(idle=idle, maximum=maximum), self.assertRaises(ValueError):
                SessionPolicy(idle, maximum)
        old = self.store.load()
        with self.assertRaises(ValueError):
            self.rights.issue(self.actor, session_policy={"idle_seconds": 3600})
        self.assertEqual(self.store.load(), old)

        token = self.rights.issue(self.actor, session_policy=SessionPolicy(30, 60))
        self.now = 129.0
        original = self.store.commit

        def delayed(*args, **kwargs):
            self.now = 130.0
            return original(*args, **kwargs)

        before = self.store.load()
        with patch.object(self.store, "commit", side_effect=delayed), self.assertRaises(PermissionError):
            self.rights.session(token, touch=True)
        self.assertEqual(self.store.load(), before)

        for invalid in (None, [], "60", [True, 90], [900, 600], [60, 90, 120]):
            generation, state = self.store.load()
            state["sessions"][digest(token.encode())]["session_policy"] = invalid
            self.store.commit(generation, state)
            self.now = 101.0
            with self.subTest(invalid=invalid), self.assertRaises(PermissionError):
                self.rights.session(token)

    def test_account_and_system_writes_use_ticket_time_at_commit(self):
        self.accounts.set_user_creation(self.actor, _SCOPE, enabled=True)
        admin = SystemAdministration(self.rights)
        admin.assign(self.actor, _SCOPE, enabled=True)

        def prepare(_version, proposed, issuer, actor):
            proposed["test_only_prepared"] = [issuer, actor]

        def create(token):
            change = self.accounts._prepare_user_creation(token, _SCOPE, prepare)
            return self.accounts._write_user_creation(change)

        def start(token, sequence):
            return admin.start(token, _SCOPE, _PASSWORD, consume_factor=lambda: ("factor", sequence))

        long = self.accounts.sign_in("test-reader", _PASSWORD, session_policy=SessionPolicy(3600))
        self.now += 901
        create(long)
        mode = start(long, 1)
        self.assertEqual(admin.check(long, _SCOPE, mode, factor="factor"), 600)
        self.now += 600
        self.assertTrue(admin.eligible(long, _SCOPE))
        with self.assertRaises(PermissionError):
            admin.check(long, _SCOPE, mode, factor="factor")

        for operation, policy in ((create, SessionPolicy(30, 60)),
                                  (lambda token: start(token, 2), SessionPolicy(30, 30))):
            token = self.accounts.sign_in("test-reader", _PASSWORD, session_policy=policy)
            begun = self.now
            self.now += 29
            commit = self.store.commit

            def at_boundary(*args, valid_during):
                self.assertEqual(valid_during[1], begun + 30)
                self.now = begun + 30
                return commit(*args, valid_during=valid_during)

            before = self.store.load()
            with patch.object(self.store, "commit", side_effect=at_boundary), self.assertRaises(PermissionError):
                operation(token)
            self.assertEqual(self.store.load(), before)

    def test_remembered_browser_stays_capped_and_keeps_a_shorter_ticket(self):
        browser = RememberedBrowsers(self.rights)
        scope, key, factor = "a" * 64, "b" * 64, "c" * 64
        cases = (("d" * 32, 3600, 40000, 900, 28800), ("e" * 32, 30, 40, 30, 40))
        for reference, idle, maximum, remembered_idle, requested in cases:
            with self.subTest(idle=idle):
                begun = self.now
                token = self.accounts.sign_in("test-reader", _PASSWORD, session_policy=SessionPolicy(idle, maximum))
                self.assertEqual(self.rights.session(token)[0], self.actor)
                params = dict(reference=reference, scope=scope, key_fingerprint=key)

                def enroll(expires):
                    browser.enroll(token, factor=factor, expires_at=expires, verified_until=begun + 120, **params)

                with self.assertRaises(PermissionError):
                    enroll(begun + requested + 1)
                enroll(begun + requested)
                self.assertEqual(session_window(self.read_ticket(token)), (begun + idle, begun + requested))
                self.now += 5
                sequence = browser.sequence(**params)
                resumed, last, expires = browser.resume(**params, sequence=sequence,
                                                        verified_until=self.now + 5, check=lambda *_: factor)
                self.assertEqual((last, expires), (begun, begun + requested))
                self.assertEqual(session_window(self.read_ticket(resumed)), (begun + remembered_idle, expires))
                self.now = begun + remembered_idle
                with self.assertRaises(PermissionError):
                    browser.sequence(**params)
                with self.assertRaises(PermissionError):
                    self.rights.session(resumed)

    def test_sql_admission_reads_policy_and_hard_expiry_from_persisted_ticket(self):
        auth = Mock(_identity="synthetic-authority", _database="Authority")
        witness = MagicMock()
        auth._connect.return_value = witness
        witness.cursor.return_value.__enter__.return_value.fetchone.return_value = (0,)
        catalog = Mock(_identity="synthetic-catalog")
        cursor = Mock()
        initial = {"actor": "synthetic", "start": 100, "last": 100}
        configured = dict(initial, session_policy=[3600, 4000])
        cases = ((initial, 1000, False), (configured, 3699, True), (configured, 3700, False),
                 (dict(configured, last=2100), 4100, False), (dict(configured, expires=1900), 1900, False),
                 (dict(configured, session_policy=None), 110, False))
        for ticket, cutoff, allowed in cases:
            with self.subTest(ticket=ticket, cutoff=cutoff), patch("craft_app.sql_search._bind") as bind:
                bind.return_value = (json.dumps(ticket), cutoff)
                cursor.reset_mock()
                cursor.fetchone.side_effect = [("issuer", 1), (0,)]
                if allowed:
                    result = admit(cursor, catalog, auth, "sample", None, "test", False, "search")
                    self.assertEqual(result, ("synthetic", "issuer", 1, cutoff))
                    mutation = cursor.execute.call_args_list[1].args[1]
                    self.assertEqual(json.loads(mutation[1]), dict(ticket, last=cutoff))
                else:
                    with self.assertRaises(PermissionError):
                        admit(cursor, catalog, auth, "sample", None, "test", False, "search")
                    cursor.execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
