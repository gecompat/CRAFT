"""Verify exact scoped administration after full portal authentication."""

from contextlib import nullcontext
import unittest
from unittest.mock import patch

from craft_app.accounts import LocalAccounts
from craft_app.activation import FirstActivation, VerifiedActivationFactor
from craft_app.archive_assignment import (
    ASSIGN_SCOPE, ArchiveAssignmentAdministration, ArchiveAssignmentHold, PreparedArchiveAssignment,
)
from craft_app.authority import SessionPolicy
from craft_app.remembered_browser import RememberedBrowsers
from craft_app.service import Rights, _authority
from craft_app.store import Store
from craft_app.system_administration import SESSION_SETTINGS_SCOPE, SystemAdministration


PASSWORD = "Synthetic example passphrase"
FACTOR = "d" * 64
UPLOAD = "synthetic:upload-limit"
CREATE = "synthetic:local-users"
LOGIN = "test-recipient"
DISPLAY = "Synthetic Recipient"
REFERENCE = "1" * 32
REVISION = "2" * 32


class PortalAdminSessionTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.now = 100
        clock = patch.object(self.store, "now", side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.rights = Rights(self.store)
        self.accounts = LocalAccounts(self.rights)
        self.admin = SystemAdministration(self.rights)
        self.activation = FirstActivation(self.accounts)
        self.actor = self.accounts.provision("test-creator", "Synthetic Creator", PASSWORD)
        self.admin.assign(self.actor, UPLOAD, enabled=True)
        self.accounts.set_user_creation(self.actor, CREATE, enabled=True)
        self.token = self.full_sign_in(self.actor)

    def full_sign_in(self, actor, sequence=1, **options):
        generation, state = self.store.load()
        token = self.rights._issue_session(state, actor, verified_portal_mfa=(state["issuer"], actor, FACTOR, sequence),
                                           **options)
        self.store.commit(generation, state)
        return token

    def confirm(self, action, *, reference=REFERENCE, token=None, **options):
        return self.accounts.confirm_user_creation_from_session(
            token or self.token, CREATE, LOGIN, DISPLAY, action=action, reference=reference, factor=FACTOR, **options)

    def test_exact_system_scope_lasts_until_normal_timeout(self):
        self.now = 750
        self.assertEqual(self.admin.check_session(self.token, UPLOAD, factor=FACTOR), 250)
        with self.admin.guard_session(self.token, UPLOAD, factor=FACTOR) as recheck:
            self.assertEqual(recheck(), 250)
            self.now = 1000
            with self.assertRaises(PermissionError):
                recheck()
        with self.assertRaises(PermissionError):
            self.accounts.check_user_creation_session(self.token, CREATE, factor=FACTOR)

    def test_password_remembered_wrong_factor_and_wrong_scope_are_denied(self):
        self.assertGreater(self.admin.check_session(self.token, UPLOAD, factor=FACTOR), 0)
        with self.assertRaises(PermissionError):
            self.admin.check_session(self.token, SESSION_SETTINGS_SCOPE, factor=FACTOR)
        with self.assertRaises(PermissionError):
            self.accounts.check_user_creation_session(self.token, CREATE, factor="changed")
        with self.assertRaises(PermissionError):
            self.admin.check_session(self.token, UPLOAD, factor="changed")
        password_only = self.accounts.sign_in("test-creator", PASSWORD)
        browsers = RememberedBrowsers(self.rights)
        device, scope, key = "a" * 32, "b" * 64, "c" * 64
        browsers.enroll(self.token, reference=device, scope=scope, key_fingerprint=key,
                        factor=FACTOR, expires_at=200, verified_until=115)
        remembered, _, _ = browsers.resume(
            device, scope=scope, key_fingerprint=key, sequence=browsers.sequence(device, scope=scope, key_fingerprint=key),
            verified_until=110, check=lambda *_: FACTOR)
        for kind, token in (("password", password_only), ("remembered", remembered)):
            with self.subTest(kind):
                with self.assertRaises(PermissionError):
                    self.admin.check_session(token, UPLOAD, factor=FACTOR)
                with self.assertRaises(PermissionError):
                    self.accounts.check_user_creation_session(token, CREATE, factor=FACTOR)
        with self.assertRaises(PermissionError):
            self.full_sign_in(self.actor)

    def test_system_scope_assigned_after_login_is_immediately_effective(self):
        scope = "synthetic:additional-upload-limit"
        with self.assertRaises(PermissionError):
            self.admin.check_session(self.token, scope, factor=FACTOR)
        self.admin.assign(self.actor, scope, enabled=True)
        self.assertGreater(self.admin.check_session(self.token, scope, factor=FACTOR), 0)
        self.admin.assign(self.actor, scope, enabled=False)
        with self.assertRaises(PermissionError):
            self.admin.check_session(self.token, scope, factor=FACTOR)

    def test_creation_scope_assigned_after_login_is_immediately_effective(self):
        actor = self.accounts.provision("test-new-creator", "Synthetic New Creator", PASSWORD)
        token = self.full_sign_in(actor)
        with self.assertRaises(PermissionError):
            self.confirm("prepare", token=token)
        self.accounts.set_user_creation(actor, CREATE, enabled=True)
        self.assertGreater(self.accounts.check_user_creation_session(token, CREATE, factor=FACTOR), 0)
        proof = self.confirm("prepare", token=token)
        self.assertEqual(self.accounts.prepare_user_account(token, CREATE, LOGIN, DISPLAY, reference=REFERENCE,
                                                            confirmation=proof, session_factor=FACTOR)["status"], "pending")

    def test_creation_scope_regrant_does_not_restore_an_old_approval(self):
        approval = self.confirm("prepare")
        self.accounts.set_user_creation(self.actor, CREATE, enabled=False)
        with self.assertRaises(PermissionError):
            self.accounts.check_user_creation_session(self.token, CREATE, factor=FACTOR)
        self.accounts.set_user_creation(self.actor, CREATE, enabled=True)
        with self.assertRaises(PermissionError):
            self.accounts.prepare_user_account(self.token, CREATE, LOGIN, DISPLAY, reference=REFERENCE,
                                               confirmation=approval, session_factor=FACTOR)
        self.assertGreater(self.accounts.check_user_creation_session(self.token, CREATE, factor=FACTOR), 0)
        fresh = self.confirm("prepare")
        self.assertEqual(self.accounts.prepare_user_account(self.token, CREATE, LOGIN, DISPLAY, reference=REFERENCE,
                                                            confirmation=fresh, session_factor=FACTOR)["status"], "pending")

    def test_activated_factor_and_initial_event_must_match(self):
        generation, state = self.store.load()
        state["local_accounts"][self.actor]["activation_factor"] = {"id": FACTOR, "last_event": 0}
        self.store.commit(generation, state)
        with self.assertRaises(PermissionError):
            self.full_sign_in(self.actor, sequence=2, verified_factor=(FACTOR, 3))
        token = self.full_sign_in(self.actor, sequence=2, verified_factor=(FACTOR, 2))
        self.assertGreater(self.admin.check_session(token, UPLOAD, factor=FACTOR), 0)
        generation, state = self.store.load()
        state["local_accounts"][self.actor]["activation_factor"]["id"] = "e" * 64
        self.store.commit(generation, state)
        with self.assertRaises(PermissionError):
            self.admin.check_session(token, UPLOAD, factor=FACTOR)
        with self.assertRaises(PermissionError):
            self.accounts.check_user_creation_session(token, CREATE, factor=FACTOR)

    def test_prepare_exact_request_and_one_use_across_operations(self):
        proof = self.confirm("prepare")
        for reference, login in (("9" * 32, LOGIN), (REFERENCE, "different")):
            with self.assertRaises(PermissionError):
                self.accounts.prepare_user_account(self.token, CREATE, login, DISPLAY, reference=reference,
                                                   confirmation=proof, session_factor=FACTOR)
        other_actor = self.accounts.provision("test-other", "Synthetic Other", PASSWORD)
        self.accounts.set_user_creation(other_actor, CREATE, enabled=True)
        for token in (self.full_sign_in(self.actor, sequence=2), self.full_sign_in(other_actor)):
            with self.assertRaises(PermissionError):
                self.accounts.prepare_user_account(token, CREATE, LOGIN, DISPLAY, reference=REFERENCE,
                                                   confirmation=proof, session_factor=FACTOR)
        result = self.accounts.prepare_user_account(self.token, CREATE, LOGIN, DISPLAY, reference=REFERENCE,
                                                     confirmation=proof, session_factor=FACTOR)
        self.assertEqual(result, {"reference": REFERENCE, "status": "pending"})
        with self.assertRaises(PermissionError):
            self.activation.issue(self.token, CREATE, LOGIN, DISPLAY, reference=REFERENCE, confirmation=proof,
                                   revision=REVISION, previous_revision=None, expires_at=180, session_factor=FACTOR)

    def test_create_replace_revoke_do_not_require_a_system_scope(self):
        self.admin.assign(self.actor, UPLOAD, enabled=False)
        params = (self.token, CREATE, LOGIN, DISPLAY)
        proof = self.confirm("create", revision=REVISION, expires_at=180)
        with self.assertRaises(PermissionError):
            self.activation.prepare_and_issue(*params, reference=REFERENCE, confirmation=proof,
                                               revision=REVISION, expires_at=181, session_factor=FACTOR)
        created = self.activation.prepare_and_issue(*params, reference=REFERENCE, confirmation=proof,
                                                    revision=REVISION, expires_at=180, session_factor=FACTOR)
        self.assertIn("invitation", created)
        status = self.activation.status(*params, reference=REFERENCE, session_factor=FACTOR)
        self.assertEqual(status, {"reference": REFERENCE, "status": "invited", "revision": REVISION})
        new_revision = "3" * 32
        proof = self.confirm("issue", revision=new_revision, previous_revision=REVISION, expires_at=179)
        with self.assertRaises(PermissionError):
            self.activation.issue(*params, reference=REFERENCE, confirmation=proof,
                                   revision=new_revision, previous_revision=None, expires_at=179, session_factor=FACTOR)
        replacement = self.activation.issue(*params, reference=REFERENCE, confirmation=proof,
                                            revision=new_revision, previous_revision=REVISION, expires_at=179,
                                            session_factor=FACTOR)
        with self.assertRaises(PermissionError):
            self.activation.inspect(REFERENCE, created["invitation"], scope=CREATE)
        proof = self.confirm("revoke", previous_revision=new_revision)
        self.activation.revoke(*params, reference=REFERENCE, confirmation=proof, previous_revision=new_revision,
                               session_factor=FACTOR)
        with self.assertRaises(PermissionError):
            self.activation.inspect(REFERENCE, replacement, scope=CREATE)

    def test_creation_write_deadline_and_separate_personal_activation(self):
        proof = self.confirm("create", revision=REVISION, expires_at=190)
        commit = self.store.commit

        def late_commit(*args, **kwargs):
            self.now = 160
            return commit(*args, **kwargs)

        params = (self.token, CREATE, LOGIN, DISPLAY)
        with patch.object(self.store, "commit", side_effect=late_commit), self.assertRaises(PermissionError):
            self.activation.prepare_and_issue(*params, reference=REFERENCE, confirmation=proof,
                                               revision=REVISION, expires_at=190, session_factor=FACTOR)
        self.assertNotIn("first_activations", self.store.load()[1])
        proof = self.confirm("create", revision=REVISION, expires_at=190)
        invited = self.activation.prepare_and_issue(*params, reference=REFERENCE, confirmation=proof,
                                                    revision=REVISION, expires_at=190, session_factor=FACTOR)
        with self.assertRaises(PermissionError):
            self.activation.activate(REFERENCE, invited["invitation"], PASSWORD, "synthetic response", scope=CREATE)
        flow = FirstActivation(self.accounts, pin_factor=lambda challenge, response: nullcontext(
            VerifiedActivationFactor(challenge, "4" * 32, 1, 175)))
        self.assertEqual(flow.activate(REFERENCE, invited["invitation"], PASSWORD, "synthetic response", scope=CREATE),
                         {"reference": REFERENCE, "status": "activated"})
        portable = _authority(self.store.load()[1])
        self.assertNotIn("portal_mfa_events", portable)
        self.assertNotIn("sessions", portable)

    def test_session_settings_keep_revision_and_actor_receipt(self):
        self.admin.assign(self.actor, SESSION_SETTINGS_SCOPE, enabled=True)
        options = dict(factor=FACTOR, operation=REFERENCE, revision=0, policy=SessionPolicy(120, 600))
        result = self.admin.change_session_settings_from_session(self.token, **options)
        self.assertEqual(self.admin.change_session_settings_from_session(self.token, confirm_only=True, **options), result)
        self.admin.assign(self.actor, SESSION_SETTINGS_SCOPE, enabled=False)
        with self.assertRaises(PermissionError):
            self.admin.change_session_settings_from_session(self.token, confirm_only=True, **options)
        self.admin.assign(self.actor, SESSION_SETTINGS_SCOPE, enabled=True)
        self.assertGreater(self.admin.check_session(self.token, SESSION_SETTINGS_SCOPE, factor=FACTOR), 0)
        for confirm_only in (True, False):
            with self.assertRaises(PermissionError):
                self.admin.change_session_settings_from_session(self.token, confirm_only=confirm_only, **options)

    def test_archive_uses_its_own_scope_and_retains_the_existing_receipt(self):
        self.admin.assign(self.actor, ASSIGN_SCOPE, enabled=True)
        owner = self.accounts.provision("test-owner", "Synthetic Owner", PASSWORD)
        authority = self.store.load()[1]["issuer"]
        service = ArchiveAssignmentAdministration(self.rights)
        profile = PreparedArchiveAssignment((authority, owner), REFERENCE, "5" * 64, 90, 150)
        hold = lambda: nullcontext(ArchiveAssignmentHold(profile, FACTOR, lambda: True))
        receipt = service.change_from_session(self.token, "assign", REVISION, 0, hold=hold)
        self.assertEqual(service.change_from_session(self.token, "assign", REVISION, 0,
                                                     hold=hold, confirm_only=True), receipt)
        with self.assertRaises(PermissionError):
            service.change_from_session(self.token, "revoke", "3" * 32, 1, hold=hold)
        self.admin.assign(self.actor, ASSIGN_SCOPE, enabled=False)
        self.admin.assign(self.actor, ASSIGN_SCOPE, enabled=True)
        with self.assertRaises(PermissionError):
            service.change_from_session(self.token, "assign", REVISION, 0, hold=hold, confirm_only=True)
