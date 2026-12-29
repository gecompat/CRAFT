"""Exercise the authority boundary with synthetic sessions and factor events."""

import unittest
from unittest.mock import Mock, patch

from craft_app.accounts import LocalAccounts
from craft_app.authority import SessionPolicy, session_policy, session_window
from craft_app.remembered_browser import RememberedBrowsers
from craft_app.service import Rights, _authority, digest
from craft_app.store import CommitOutcomeUnknown, Store
from craft_app.system_administration import (SESSION_SETTINGS_SCOPE, SessionSettingsUnconfirmed, StaleSessionSettings,
                                             SystemAdministration, require_session_settings_rollback)


_SCOPE = "portal-system"
_FACTOR = "synthetic-factor"
_PASSWORD = "Sample-only passphrase"


class SystemAdministrationTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.now = 12_000.0
        self.store.now = lambda: self.now
        self.rights = Rights(self.store)
        self.accounts = LocalAccounts(self.rights)
        self.actor = self.accounts.provision("test-reader", "Synthetic Reader", _PASSWORD, first=True)
        self.token = self.accounts.sign_in("test-reader", _PASSWORD)
        self.admin = SystemAdministration(self.rights)

    def start(self, sequence=10, *, consume=None):
        return self.admin.start(self.token, _SCOPE, _PASSWORD,
                                consume_factor=consume if consume is not None else lambda: (_FACTOR, sequence))

    def check(self, mode):
        return self.admin.check(self.token, _SCOPE, mode, factor=_FACTOR)

    def settings_mode(self):
        self.admin.assign(self.actor, SESSION_SETTINGS_SCOPE, enabled=True)
        return self.admin.start(self.token, SESSION_SETTINGS_SCOPE, _PASSWORD, consume_factor=lambda: (_FACTOR, 10))

    def settings(self, mode, *, operation="a" * 32, revision=0, confirm_only=False):
        return self.admin.change_session_settings(self.token, mode, factor=_FACTOR, operation=operation,
            revision=revision, policy=SessionPolicy(4200, 7200), confirm_only=confirm_only)

    def test_session_settings_default_revision_and_exact_scope(self):
        self.admin.assign(self.actor, _SCOPE, enabled=True)
        default = SessionPolicy(3600, 28800)
        self.assertEqual(self.admin.session_settings(default), {"revision": 0, "idleSeconds": 3600, "maxSeconds": 28800})
        with self.assertRaises(PermissionError):
            self.settings(self.start(sequence=9))
        mode = self.settings_mode()
        receipt = self.settings(mode)
        self.assertEqual(receipt["revision"], 1)
        current = self.store.load()
        self.assertEqual(SystemAdministration(Rights(self.store)).session_settings(default),
                         {"revision": 1, "idleSeconds": 4200, "maxSeconds": 7200})
        self.assertEqual(self.settings(mode), receipt)
        self.assertEqual(self.settings(mode, confirm_only=True), receipt)
        with self.assertRaises(StaleSessionSettings):
            self.settings(mode, operation="b" * 32)
        self.assertEqual(self.store.load(), current)
        with self.assertRaises(PermissionError):
            require_session_settings_rollback(current[1], default)
        require_session_settings_rollback(current[1], SessionPolicy(3600, 7200))
        self.assertEqual(session_policy(current[1]["sessions"][digest(self.token.encode())]), SessionPolicy())

    def test_session_settings_account_entitlement_and_clock_hold_until_commit(self):
        mode = self.settings_mode()
        commit = self.store.commit

        def expire(*args, **kwargs):
            self.now = kwargs["valid_during"][1]
            return commit(*args, **kwargs)

        before = self.store.load()
        with patch.object(self.store, "commit", expire), self.assertRaises(PermissionError):
            self.settings(mode)
        self.assertEqual(self.store.load(), before)
        self.now -= 1

        def withdraw(*args, **kwargs):
            generation, state = self.store.load()
            del state["system_admin_grants"][self.actor][SESSION_SETTINGS_SCOPE]
            commit(generation, state)
            return commit(*args, **kwargs)

        with patch.object(self.store, "commit", withdraw), self.assertRaises(PermissionError):
            self.settings(mode)
        self.assertEqual(self.admin.session_settings(SessionPolicy(3600))["revision"], 0)
        with self.assertRaises(PermissionError):
            self.settings(mode, confirm_only=True)

    def test_session_settings_lost_acknowledgement_is_confirmed_without_a_write(self):
        mode = self.settings_mode()
        commit = self.store.commit

        def unknown(*args, **kwargs):
            commit(*args, **kwargs)
            raise CommitOutcomeUnknown()

        with patch.object(self.store, "commit", side_effect=unknown) as write, self.assertRaises(SessionSettingsUnconfirmed):
            self.settings(mode)
        write.assert_called_once()
        with patch.object(self.store, "commit") as write:
            self.assertEqual(self.settings(mode, confirm_only=True)["revision"], 1)
            with self.assertRaises(SessionSettingsUnconfirmed):
                self.settings(mode, operation="b" * 32, confirm_only=True)
            write.assert_not_called()

    def test_session_settings_receipt_is_visible_only_to_its_own_authorized_account(self):
        mode = self.settings_mode()
        first = self.settings(mode)
        other_actor = self.accounts.provision("test-other-admin", "Other Synthetic Editor", _PASSWORD)
        other_token = self.accounts.sign_in("test-other-admin", _PASSWORD)
        self.admin.assign(other_actor, SESSION_SETTINGS_SCOPE, enabled=True)
        other_mode = self.admin.start(other_token, SESSION_SETTINGS_SCOPE, _PASSWORD,
                                     consume_factor=lambda: (_FACTOR, 20))

        def other(operation, revision, *, confirm_only):
            return self.admin.change_session_settings(other_token, other_mode, factor=_FACTOR, operation=operation,
                revision=revision, policy=SessionPolicy(4200, 7200), confirm_only=confirm_only)

        before = self.store.load()
        denied = []
        for operation in (first["operation"], "b" * 32):
            with self.assertRaises(SessionSettingsUnconfirmed) as refusal:
                other(operation, 0, confirm_only=True)
            denied.append(str(refusal.exception))
        self.assertEqual(denied[0], denied[1])
        self.assertEqual(self.store.load(), before)
        second = other(first["operation"], 1, confirm_only=False)
        self.assertEqual(second["revision"], 2)
        self.assertNotEqual(second["receipt"], first["receipt"])
        self.assertEqual(other(first["operation"], 1, confirm_only=True), second)
        self.assertEqual(self.settings(mode, confirm_only=True), first)

    def test_remembered_session_selects_the_current_settings_at_issuance(self):
        browser = RememberedBrowsers(self.rights)
        reference, scope, key, factor = "a" * 32, "b" * 64, "c" * 64, "d" * 64
        self.accounts.provision("test-browser", "Synthetic Browser Reader", _PASSWORD)
        original = self.accounts.sign_in("test-browser", _PASSWORD)
        browser.enroll(original, reference=reference, scope=scope, key_fingerprint=key, factor=factor,
                       expires_at=self.now + 6000, verified_until=self.now + 60)
        self.settings(self.settings_mode())
        sequence = browser.sequence(reference, scope=scope, key_fingerprint=key)
        token, _, expires = browser.resume(reference, scope=scope, key_fingerprint=key,
            sequence=sequence, verified_until=self.now + 30, check=lambda *_: factor,
            session_policy=SessionPolicy(3600), use_configured_policy=True)
        ticket = self.store.load()[1]["sessions"][digest(token.encode())]
        self.assertEqual(session_policy(ticket), SessionPolicy(4200, 7200))
        self.assertEqual(session_window(ticket), (self.now + 4200, expires))

    def test_denies_legacy_admin_users_create_and_content_grants(self):
        self.accounts.set_user_creation(self.actor, _SCOPE, enabled=True)
        self.rights.change(self.actor, ["system:admin"])
        consume = Mock(return_value=(_FACTOR, 10))
        self.assertFalse(self.admin.eligible(self.token, _SCOPE))
        with self.assertRaises(PermissionError):
            self.start(consume=consume)
        consume.assert_not_called()
        self.assertEqual(self.rights.check(self.token), {"system:admin"})
        self.assertEqual(self.accounts._user_creation_authority(
            self.store.load()[1], self.token, _SCOPE, self.now)[1], self.actor)

    def test_mode_is_exactly_bound_to_session_scope_and_current_factor(self):
        self.admin.assign(self.actor, _SCOPE, enabled=True)
        self.admin.assign(self.actor, "other-scope", enabled=True)
        self.assertTrue(self.admin.eligible(self.token, _SCOPE))
        mode = self.start()
        self.assertEqual(self.check(mode), 600)
        other = self.accounts.sign_in("test-reader", _PASSWORD)
        for token, scope, receipt, factor in ((other, _SCOPE, mode, _FACTOR),
                                               (self.token, "other-scope", mode, _FACTOR),
                                               (self.token, _SCOPE, "x" * 43, _FACTOR),
                                               (self.token, _SCOPE, mode, "changed-factor"),
                                               (self.token, _SCOPE, mode, None)):
            with self.subTest(scope=scope, factor=factor), self.assertRaises(PermissionError):
                self.admin.check(token, scope, receipt, factor=factor)
        self.assertEqual(self.rights.check(self.token), set())
        self.assertTrue(self.admin.stop(self.token, _SCOPE, mode))
        self.assertFalse(self.admin.stop(self.token, _SCOPE, mode))
        with self.assertRaises(PermissionError):
            self.check(mode)
        self.assertTrue(self.admin.eligible(self.token, _SCOPE))

    def test_wrong_password_and_factor_cannot_activate(self):
        self.admin.assign(self.actor, _SCOPE, enabled=True)
        consume = Mock(return_value=(_FACTOR, 10))
        with self.assertRaises(PermissionError):
            self.admin.start(self.token, _SCOPE, "different passphrase", consume_factor=consume)
        consume.assert_not_called()
        with self.assertRaises(PermissionError):
            self.start(consume=lambda: None)
        before = self.store.load()
        self.assertEqual(self.check(self.start(10)), 600)
        with self.assertRaises(PermissionError):
            self.start(10)
        self.assertEqual(self.store.load()[0], before[0] + 1)

    def test_regrant_cannot_restore_previous_mode_or_factor_event(self):
        self.admin.assign(self.actor, _SCOPE, enabled=True)
        mode = self.start()
        self.admin.assign(self.actor, _SCOPE, enabled=False)
        self.assertFalse(self.admin.eligible(self.token, _SCOPE))
        with self.assertRaises(PermissionError):
            self.check(mode)
        self.admin.assign(self.actor, _SCOPE, enabled=True)
        self.assertTrue(self.admin.eligible(self.token, _SCOPE))
        with self.assertRaises(PermissionError):
            self.check(mode)
        with self.assertRaises(PermissionError):
            self.start(10)
        self.assertEqual(self.check(self.start(11)), 600)

    def test_mfa_is_consumed_once_when_concurrent_revocation_wins(self):
        self.admin.assign(self.actor, _SCOPE, enabled=True)
        consume = Mock(return_value=(_FACTOR, 10))
        commit = self.store.commit

        def revoke_before_commit(version, state, *, valid_during=None):
            with patch.object(self.store, "commit", commit):
                self.admin.assign(self.actor, _SCOPE, enabled=False)
                self.admin.assign(self.actor, _SCOPE, enabled=True)
            return commit(version, state, valid_during=valid_during)

        with patch.object(self.store, "commit", side_effect=revoke_before_commit):
            with self.assertRaises(PermissionError):
                self.start(consume=consume)
        consume.assert_called_once_with()
        self.assertNotIn("system_admin_mode", self.store.load()[1]["sessions"][digest(self.token.encode())])

    def test_lost_commit_ack_never_repeats_confirmation(self):
        self.admin.assign(self.actor, _SCOPE, enabled=True)
        consume = Mock(return_value=(_FACTOR, 10))
        commit = self.store.commit

        def write_and_lose(*args, **kwargs):
            commit(*args, **kwargs)
            raise CommitOutcomeUnknown("Synthetic lost acknowledgement")

        with patch.object(self.store, "commit", side_effect=write_and_lose) as write:
            with self.assertRaises(CommitOutcomeUnknown):
                self.start(consume=consume)
        consume.assert_called_once_with()
        write.assert_called_once()
        with self.assertRaises(PermissionError):
            self.start(10)
        self.assertEqual(self.check(self.start(11)), 600)

    def test_confirmation_expiry_uses_actual_write_clock(self):
        self.admin.assign(self.actor, _SCOPE, enabled=True)
        commit = self.store.commit

        def expire_before_commit(version, state, *, valid_during=None):
            self.now += 60
            return commit(version, state, valid_during=valid_during)

        before = self.store.load()
        with patch.object(self.store, "commit", side_effect=expire_before_commit):
            with self.assertRaises(PermissionError):
                self.start()
        self.assertEqual(self.store.load(), before)

    def test_grant_account_session_and_mode_windows_are_independent(self):
        self.admin.assign(self.actor, _SCOPE, enabled=True, valid_from=self.now + 3, valid_until=self.now + 50)
        self.assertFalse(self.admin.eligible(self.token, _SCOPE))
        self.now += 3
        mode = self.start()
        self.assertEqual(self.check(mode), 47)
        self.rights.policy(self.actor, valid_until=self.now + 2)
        self.assertEqual(self.check(mode), 2)
        self.now += 2
        with self.assertRaises(PermissionError):
            self.check(mode)
        self.rights.policy(self.actor)
        self.now = 12_050
        with self.assertRaises(PermissionError):
            self.check(mode)
        self.admin.assign(self.actor, _SCOPE, enabled=True)
        latest = self.start(11)
        self.now += 600
        self.assertTrue(self.admin.eligible(self.token, _SCOPE))
        with self.assertRaises(PermissionError):
            self.check(latest)
        self.now = 12_899
        near_idle = self.start(12)
        self.assertEqual(self.check(near_idle), 1)
        self.now += 1
        self.assertFalse(self.admin.eligible(self.token, _SCOPE))

    def test_scope_and_current_credential_are_checked_inside_guard(self):
        self.admin.assign(self.actor, _SCOPE, enabled=True)
        mode = self.start()
        with self.admin.guard(self.token, _SCOPE, mode, factor=_FACTOR) as recheck:
            self.assertEqual(recheck(), 600)
            self.now += 600
            with self.assertRaises(PermissionError):
                recheck()
        self.now = 12_001
        version, state = self.store.load()
        state["local_accounts"][self.actor]["login"] = "changed-reader"
        self.store.commit(version, state)
        self.assertTrue(self.admin.eligible(self.token, _SCOPE))
        with self.assertRaises(PermissionError):
            self.check(mode)

    def test_remembered_session_never_inherits_elevation_and_recovery_excludes_it(self):
        self.admin.assign(self.actor, _SCOPE, enabled=True)
        browsers = RememberedBrowsers(self.rights)
        device, scope, key = "a" * 32, "b" * 64, "c" * 64
        # A regular local pilot account uses an explicit portal grant only.
        version, state = self.store.load()
        state["local_accounts"][self.actor]["administrator"] = False
        self.store.commit(version, state)
        browsers.enroll(self.token, reference=device, scope=scope, key_fingerprint=key,
                        factor="d" * 64, expires_at=self.now + 20, verified_until=self.now + 15)
        mode = self.start()
        self.assertEqual(self.check(mode), 20)
        portable = _authority(self.store.load()[1])
        for field in ("system_admin_grants", "system_admin_factor_events", "sessions"):
            self.assertNotIn(field, portable)
        sequence = browsers.sequence(device, scope=scope, key_fingerprint=key)
        resumed, _, _ = browsers.resume(device, scope=scope, key_fingerprint=key, sequence=sequence,
                                        verified_until=self.now + 10, check=lambda *_: "d" * 64)
        self.assertTrue(self.admin.eligible(resumed, _SCOPE))
        with self.assertRaises(PermissionError):
            self.admin.check(resumed, _SCOPE, mode, factor=_FACTOR)
        with self.assertRaises(PermissionError):
            self.check(mode)
