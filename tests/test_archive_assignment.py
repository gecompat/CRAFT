"""Verify the synthetic assignment CAS through real authority and system modes."""

from contextlib import contextmanager, nullcontext
from dataclasses import replace
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import uuid4

from craft_app.accounts import LocalAccounts
from craft_app.archive_assignment import (
    ASSIGN_SCOPE, REVOKE_SCOPE, ArchiveAssignmentAdministration, ArchiveAssignmentHold, PreparedArchiveAssignment,
)
from craft_app.service import Rights
from craft_app.store import CommitOutcomeUnknown, Store
from craft_app.system_administration import SystemAdministration


_PASSWORD = "Sample-only assignment passphrase"
_FACTOR = "synthetic-operator-factor"


class ArchiveAssignmentTests(TestCase):
    def setUp(self):
        self.store = Store()
        self.now = 12_000.0
        self.store.now = lambda: self.now
        self.rights = Rights(self.store)
        self.accounts = LocalAccounts(self.rights)
        self.admin_actor = self.accounts.provision("synthetic-control", "Synthetic control", _PASSWORD, first=True)
        self.owner = self.accounts.provision("synthetic-owner", "Synthetic owner", _PASSWORD)
        self.other = self.accounts.provision("synthetic-other", "Synthetic alternate", _PASSWORD)
        self.admin_token = self.accounts.sign_in("synthetic-control", _PASSWORD)
        self.owner_token = self.accounts.sign_in("synthetic-owner", _PASSWORD)
        self.other_token = self.accounts.sign_in("synthetic-other", _PASSWORD)
        self.rights.change(self.owner, ("ordinary-owner-document",))
        self.rights.change(self.other, ("ordinary-other-document",))
        self.admin = SystemAdministration(self.rights)
        self.service = ArchiveAssignmentAdministration(self.rights)
        issuer = self.store.load()[1]["issuer"]
        self.profile = PreparedArchiveAssignment((issuer, self.owner), uuid4().hex, "5" * 64, 11_900.0, 12_400.0)
        self.label = "archive-draft-" + self.profile.reference
        self.sequence = 0

    def start(self, scope):
        self.admin.assign(self.admin_actor, scope, enabled=True)
        self.sequence += 1
        return self.admin.start(self.admin_token, scope, _PASSWORD, consume_factor=lambda: (_FACTOR, self.sequence))

    def apply(self, mode, action, operation, revision, *, profile=None, factor=_FACTOR, check=lambda: True, **options):
        approved = ArchiveAssignmentHold(profile or self.profile, factor, check)
        return self.service.change(self.admin_token, mode, action, operation, revision,
                                   hold=lambda: nullcontext(approved), **options)

    def test_receipt_survives_other_activity_and_revoke_keeps_unrelated_grants(self):
        operation = uuid4().hex
        mode = self.start(ASSIGN_SCOPE)
        with self.assertRaises(PermissionError):
            self.apply(mode, "assign", operation, 0, confirm_only=True)
        initial = self.store.load()[0]
        added = self.apply(mode, "assign", operation, 0)
        self.assertEqual(self.store.load()[0], initial + 1)
        self.assertEqual((added["operation"], added["revision"], added["status"]), (operation, 1, "assigned"))
        self.assertEqual(set(added), {"operation", "revision", "status", "receipt"})
        self.assertEqual(self.rights.session(self.owner_token)[1], {"ordinary-owner-document", self.label})
        self.assertEqual(self.rights.session(self.other_token)[1], {"ordinary-other-document"})

        self.rights.change(self.other, ("unrelated-revision",))
        recovered_mode = self.start(ASSIGN_SCOPE)
        before = self.store.load()
        self.assertEqual(self.apply(recovered_mode, "assign", operation, 0, confirm_only=True), added)
        self.assertEqual(self.apply(recovered_mode, "assign", operation, 0), added)
        self.assertEqual(self.store.load(), before)
        with self.assertRaises(PermissionError):
            self.apply(recovered_mode, "revoke", uuid4().hex, 1)

        revoke = self.start(REVOKE_SCOPE)
        removal = uuid4().hex
        removed = self.apply(revoke, "revoke", removal, 1)
        self.assertEqual((removed["revision"], removed["status"]), (2, "revoked"))
        self.assertEqual(self.apply(revoke, "revoke", removal, 1), removed)
        self.assertEqual(self.rights.session(self.owner_token)[1], {"ordinary-owner-document"})
        self.assertEqual(self.rights.session(self.other_token)[1], {"unrelated-revision"})
        self.assertEqual(self.apply(self.start(ASSIGN_SCOPE), "assign", operation, 0), added)

    def test_failures_leave_the_grant_and_receipt_absent(self):
        wrong_mode = self.start("upload-settings")
        operation = uuid4().hex
        before = self.store.load()
        with self.assertRaises(PermissionError):
            self.apply(wrong_mode, "assign", operation, 0)
        self.assertEqual(self.store.load(), before)

        mode = self.start(ASSIGN_SCOPE)
        before = self.store.load()
        failing = ({"factor": "different-factor"}, {"check": Mock(side_effect=(True, False))},
                   {"profile": replace(self.profile, owner=(self.profile.owner[0], uuid4().hex))},
                   {"profile": replace(self.profile, valid_until=self.now)})
        for options in failing:
            with self.subTest(fields=tuple(options)), self.assertRaises(PermissionError):
                self.apply(mode, "assign", operation, 0, **options)
        self.assertEqual(self.store.load(), before)

        approved = self.apply(mode, "assign", operation, 0)
        before = self.store.load()
        for revision, profile in ((1, self.profile), (0, replace(self.profile, profile_sha256="6" * 64)),
                                  (0, replace(self.profile, owner=(self.profile.owner[0], self.other)))):
            with self.assertRaises(PermissionError):
                self.apply(mode, "assign", operation, revision, profile=profile)
        with self.assertRaises(PermissionError):
            self.apply(mode, "assign", uuid4().hex, 0, profile=replace(
                self.profile, owner=(self.profile.owner[0], self.other)))
        self.assertEqual(self.store.load(), before)
        self.assertEqual(self.apply(mode, "assign", operation, 0), approved)

    def test_revoke_removes_a_bound_grant_from_a_blocked_owner(self):
        mode = self.start(ASSIGN_SCOPE)
        self.apply(mode, "assign", uuid4().hex, 0)
        self.accounts.block("synthetic-owner", admin=("synthetic-control", _PASSWORD))
        self.assertIn(self.label, self.store.load()[1]["grants"][self.owner])
        with self.assertRaises(PermissionError):
            self.rights.session(self.owner_token)
        wrong = replace(self.profile, profile_sha256="7" * 64)
        revoke = self.start(REVOKE_SCOPE)
        before = self.store.load()
        with self.assertRaises(PermissionError):
            self.apply(revoke, "revoke", uuid4().hex, 1, profile=wrong)
        self.assertEqual(self.store.load(), before)
        removed = self.apply(revoke, "revoke", uuid4().hex, 1)
        self.assertEqual(removed["status"], "revoked")
        _, state = self.store.load()
        self.assertEqual(state["grants"][self.owner], ["ordinary-owner-document"])
        self.assertIn(self.owner, state["blocked_actors"])
        after = self.store.load()
        with self.assertRaises(PermissionError):
            self.apply(self.start(ASSIGN_SCOPE), "assign", uuid4().hex, 2)
        self.assertEqual(self.store.load()[1]["grants"], after[1]["grants"])

    def test_revoke_cannot_reappear_when_an_expired_owner_becomes_current(self):
        mode = self.start(ASSIGN_SCOPE)
        self.apply(mode, "assign", uuid4().hex, 0)
        self.rights.policy(self.owner, valid_until=self.now)
        new_operation = uuid4().hex
        with self.assertRaises(PermissionError):
            self.apply(mode, "assign", new_operation, 0, profile=replace(self.profile, reference=uuid4().hex))
        self.assertEqual(self.rights.session(self.owner_token)[1], set())
        revoke = self.start(REVOKE_SCOPE)
        operation = uuid4().hex
        removed = self.apply(revoke, "revoke", operation, 1)
        self.assertEqual(removed["status"], "revoked")
        self.rights.policy(self.owner)
        self.assertEqual(self.rights.session(self.owner_token)[1], {"ordinary-owner-document"})
        self.assertEqual(self.apply(revoke, "revoke", operation, 1, confirm_only=True), removed)

    def test_expiry_at_compare_and_set_and_concurrent_scope_withdrawal(self):
        mode = self.start(ASSIGN_SCOPE)
        operation = uuid4().hex
        before = self.store.load()
        commit = self.store.commit

        def expired(*args, **kwargs):
            self.now = self.profile.valid_until
            return commit(*args, **kwargs)

        with patch.object(self.store, "commit", side_effect=expired):
            with self.assertRaises(PermissionError):
                self.apply(mode, "assign", operation, 0)
        self.assertEqual(self.store.load(), before)
        self.now -= 1

        def revoked(*args, **kwargs):
            with patch.object(self.store, "commit", commit):
                self.admin.assign(self.admin_actor, ASSIGN_SCOPE, enabled=False)
            return commit(*args, **kwargs)

        with patch.object(self.store, "commit", side_effect=revoked):
            with self.assertRaises(PermissionError):
                self.apply(mode, "assign", operation, 0)
        self.assertEqual(self.rights.session(self.owner_token)[1], {"ordinary-owner-document"})
        renewed = self.start(ASSIGN_SCOPE)
        with self.assertRaises(PermissionError):
            self.apply(renewed, "assign", operation, 0, confirm_only=True)

    def test_lost_acknowledgement_retains_one_commit_and_same_receipt(self):
        operation = uuid4().hex
        mode = self.start(ASSIGN_SCOPE)
        commit = self.store.commit
        held = False

        @contextmanager
        def hold():
            nonlocal held
            held = True
            try:
                yield ArchiveAssignmentHold(self.profile, _FACTOR, lambda: held)
            finally:
                held = False

        def lost(*args, **kwargs):
            self.assertTrue(held)
            commit(*args, **kwargs)
            raise CommitOutcomeUnknown("Synthetic lost acknowledgement")

        with patch.object(self.store, "commit", side_effect=lost) as writes:
            with self.assertRaisesRegex(RuntimeError, "Check this operation"):
                self.service.change(self.admin_token, mode, "assign", operation, 0, hold=hold)
            writes.assert_called_once()
        self.assertFalse(held)
        self.rights.change(self.other, ("unrelated-revision",))
        before = self.store.load()
        receipt = self.apply(mode, "assign", operation, 0, confirm_only=True)
        self.assertEqual((receipt["revision"], receipt["status"]), (1, "assigned"))
        self.assertEqual(self.apply(mode, "assign", operation, 0), receipt)
        self.assertEqual(self.store.load(), before)
