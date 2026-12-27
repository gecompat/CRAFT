"""Exercise the authority boundary with synthetic, pinned portal proof inputs."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import unittest
from unittest.mock import patch

from craft_app.accounts import LocalAccounts
from craft_app.authority import SessionPolicy
from craft_app.remembered_browser import RememberedBrowsers, invalidate_remembered_browsers
from craft_app.service import Rights, _authority, digest
from craft_app.store import CommitOutcomeUnknown, StaleGeneration, Store


_DEVICE = "a" * 32
_SCOPE = "b" * 64
_KEY = "c" * 64
_FACTOR = "d" * 64
_PASSWORD = "Sample-only passphrase"


class RememberedBrowserTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.now = 12_000.0
        self.store.now = lambda: self.now
        self.rights = Rights(self.store)
        self.accounts = LocalAccounts(self.rights)
        self.actor = self.accounts.provision("test-reader", "Synthetic Reader", _PASSWORD)
        self.token = self.accounts.sign_in("test-reader", _PASSWORD)
        self.browser = RememberedBrowsers(self.rights)

    def enroll(self):
        self.browser.enroll(self.token, reference=_DEVICE, scope=_SCOPE, factor=_FACTOR,
                            key_fingerprint=_KEY, expires_at=40_800.0, verified_until=12_120.0)

    def sequence(self):
        return self.browser.sequence(_DEVICE, scope=_SCOPE, key_fingerprint=_KEY)

    def resume(self, sequence, *, check=None, verified_until=None, session_policy=None):
        def verify(issuer, actor):
            self.assertEqual((issuer, actor), (self.store.load()[1]["issuer"], self.actor))
            return _FACTOR

        return self.browser.resume(_DEVICE, scope=_SCOPE, key_fingerprint=_KEY,
                                   sequence=sequence, verified_until=verified_until or self.now + 30,
                                   check=verify if check is None else check, session_policy=session_policy)

    def test_new_normal_session_uses_current_rights_and_keeps_mfa_window(self):
        self.enroll()
        self.rights.change(self.actor, ["new-synthetic-label"])
        self.now += 70
        # A new service instance keeps only the durable grant, and needs new proof.
        self.browser = RememberedBrowsers(Rights(self.store))
        sequence = self.sequence()
        token, last, expires = self.resume(sequence)
        self.assertNotEqual(token, self.token)
        with self.assertRaises(PermissionError):
            self.rights.session(self.token)
        self.assertEqual(self.rights.session(token)[1], {"new-synthetic-label"})
        self.assertEqual((last, expires), (12_000.0, 40_800.0))
        state = self.store.load()[1]
        self.assertEqual(state["sessions"][digest(token.encode())], {
            "actor": self.actor, "start": self.now, "last": last, "expires": expires,
            "remembered_browser": _DEVICE,
        })
        for field in ("sessions", "remembered_browsers"):
            self.assertNotIn(field, _authority(state))
        with self.assertRaises(PermissionError):
            self.resume(sequence)

    def test_only_deliberate_activity_extends_idle_and_absolute_boundary_holds(self):
        self.enroll()
        self.now += 890
        token, last, _ = self.resume(self.sequence())
        self.assertEqual(last, 12_000.0)
        self.rights.session(token, touch=True)
        self.now += 10
        with self.assertRaises(PermissionError):
            self.sequence()
        with self.assertRaises(PermissionError):
            self.browser.activity(token, _DEVICE, scope=_SCOPE)

    def test_activity_can_continue_up_to_original_absolute_boundary(self):
        self.enroll()
        sequence = self.sequence()
        token, _, _ = self.resume(sequence)
        for _ in range(32):
            self.now += 890
            self.assertEqual(self.browser.activity(token, _DEVICE, scope=_SCOPE), self.now)
        self.now = 40_799.0
        token, last, _ = self.resume(self.sequence())
        self.assertEqual(last, 40_480.0)
        self.now += 1
        with self.assertRaises(PermissionError):
            self.rights.session(token)
        with self.assertRaises(PermissionError):
            self.sequence()

    def test_enrollment_preserves_the_configured_session_and_caps_only_the_sign_in_grant(self):
        self.token = self.accounts.sign_in("test-reader", _PASSWORD, session_policy=SessionPolicy(3600))
        self.enroll()
        self.now = 12_900
        with self.assertRaises(PermissionError):
            self.sequence()
        self.assertEqual(self.browser.session_window(self.token, _DEVICE, scope=_SCOPE),
                         (12_900, 12_000, 15_600, 40_800))
        self.now = 15_599
        self.assertEqual(self.browser.activity(self.token, _DEVICE, scope=_SCOPE), 15_599)
        with self.assertRaises(PermissionError):
            self.sequence()
        self.assertEqual(self.store.load()[1]["remembered_browsers"][_DEVICE]["last"], 12_000)
        self.now = 19_199
        with self.assertRaises(PermissionError):
            self.browser.session_window(self.token, _DEVICE, scope=_SCOPE)

    def test_explicit_resume_starts_normal_idle_without_refreshing_the_grant(self):
        self.enroll()
        self.now += 899
        sequence = self.sequence()
        token, last, expires = self.resume(sequence, session_policy=SessionPolicy(3600))
        self.assertEqual((last, expires), (12_899, 40_800))
        self.assertEqual(self.store.load()[1]["remembered_browsers"][_DEVICE]["last"], 12_000)
        with self.assertRaises(PermissionError):
            self.resume(sequence, session_policy=SessionPolicy(3600))

        self.now = 12_900
        with self.assertRaises(PermissionError):
            self.sequence()
        self.assertEqual(self.browser.session_window(token, _DEVICE, scope=_SCOPE),
                         (12_900, 12_899, 16_499, 40_800))
        self.now = 16_498
        self.assertEqual(self.browser.activity(token, _DEVICE, scope=_SCOPE), self.now)
        self.assertEqual(self.browser.session_window(token, _DEVICE, scope=_SCOPE),
                         (16_498, 16_498, 20_098, 40_800))
        self.assertEqual(self.store.load()[1]["remembered_browsers"][_DEVICE]["last"], 12_000)
        with self.assertRaises(PermissionError):
            self.sequence()
        self.now = 20_098
        with self.assertRaises(PermissionError):
            self.browser.activity(token, _DEVICE, scope=_SCOPE)
        with self.assertRaises(PermissionError):
            self.rights.session(token)

    def test_normal_resume_retains_original_absolute_boundary_and_live_binding(self):
        self.browser.enroll(self.token, reference=_DEVICE, scope=_SCOPE, factor=_FACTOR,
                            key_fingerprint=_KEY, expires_at=12_920, verified_until=12_120)
        self.now = 12_890
        token, _, _ = self.resume(self.sequence(), session_policy=SessionPolicy(3600))
        self.now = 12_919
        self.assertEqual(self.browser.session_window(token, _DEVICE, scope=_SCOPE),
                         (12_919, 12_890, 16_490, 12_920))
        with self.assertRaises(PermissionError):
            self.browser.session_window(token, _DEVICE, scope="e" * 64)
        self.assertEqual(self.browser.activity(token, _DEVICE, scope=_SCOPE), 12_919)
        self.now = 12_920
        with self.assertRaises(PermissionError):
            self.browser.session_window(token, _DEVICE, scope=_SCOPE)
        with self.assertRaises(PermissionError):
            self.rights.session(token)

    def test_ordinary_activity_never_revives_a_grant_that_expires_at_the_write(self):
        self.enroll()
        sequence = self.sequence()
        token, _, _ = self.resume(sequence, session_policy=SessionPolicy(3600))
        self.now = 12_899
        next_sequence = self.sequence()
        commit = self.store.commit

        def delayed(*args, **kwargs):
            self.now = 12_900
            return commit(*args, **kwargs)

        before = self.store.load()
        with patch.object(self.store, "commit", side_effect=delayed), self.assertRaises(PermissionError):
            self.browser.activity(token, _DEVICE, scope=_SCOPE)
        self.assertEqual(self.store.load(), before)
        with self.assertRaises(PermissionError):
            self.resume(next_sequence, session_policy=SessionPolicy(3600))
        self.assertEqual(self.browser.activity(token, _DEVICE, scope=_SCOPE), 12_900)
        self.assertEqual(self.store.load()[1]["remembered_browsers"][_DEVICE]["last"], 12_000)

        owner = self.accounts.sign_in("test-reader", _PASSWORD)
        self.assertTrue(self.browser.revoke(owner, _DEVICE, scope=_SCOPE))
        with self.assertRaises(PermissionError):
            self.browser.session_window(token, _DEVICE, scope=_SCOPE)
        with self.assertRaises(PermissionError):
            self.rights.session(token)

    def test_denies_missing_wrong_context_stale_factor_and_expired_freshness(self):
        missing = None
        try:
            self.sequence()
        except PermissionError as exc:
            missing = str(exc)
        self.assertIsNotNone(missing)
        self.enroll()
        sequence = self.sequence()
        generation = self.store.load()[0]
        for field, value in (("scope", "e" * 64), ("key_fingerprint", "e" * 64), ("sequence", "e" * 32),
                             ("verified_until", self.now), ("check", lambda *_: "e" * 64)):
            arguments = dict(scope=_SCOPE, key_fingerprint=_KEY, sequence=sequence,
                             verified_until=self.now + 10, check=lambda *_: _FACTOR)
            arguments[field] = value
            with self.subTest(field=field):
                with self.assertRaises(PermissionError) as denied:
                    self.browser.resume(_DEVICE, **arguments)
                self.assertEqual(str(denied.exception), missing)
                self.assertEqual(self.store.load()[0], generation)

    def test_proof_deadline_checked_at_the_write_boundary(self):
        self.enroll()
        sequence = self.sequence()
        before = self.store.load()
        commit = self.store.commit

        def advance_then_commit(version, state, **kwargs):
            self.now += 10
            return commit(version, state, **kwargs)

        with patch.object(self.store, "commit", side_effect=advance_then_commit):
            with self.assertRaises(PermissionError):
                self.resume(sequence, verified_until=self.now + 10)
        self.assertEqual(self.store.load(), before)

    def test_parallel_replay_can_issue_only_one_session(self):
        self.enroll()
        sequence = self.sequence()
        both_verified = Barrier(2, timeout=5)

        def verify(*_):
            both_verified.wait()
            return _FACTOR

        def attempt(_):
            try:
                return self.resume(sequence, check=verify)
            except PermissionError:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(attempt, range(2)))
        successes = [outcome for outcome in outcomes if outcome is not None]
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(self.store.load()[1]["sessions"]), 1)

    def test_lost_commit_ack_does_not_retry_or_issue_a_second_token(self):
        self.enroll()
        sequence = self.sequence()
        commit = self.store.commit

        def lose_reply(*args, **kwargs):
            commit(*args, **kwargs)
            raise CommitOutcomeUnknown("Synthetic lost acknowledgement")

        with patch.object(self.store, "commit", side_effect=lose_reply) as write:
            with self.assertRaises(CommitOutcomeUnknown):
                self.resume(sequence)
        write.assert_called_once()
        self.assertEqual(len(self.store.load()[1]["sessions"]), 1)
        with self.assertRaises(PermissionError):
            self.resume(sequence)

    def test_signout_wins_over_pending_resume(self):
        self.enroll()
        sequence = self.sequence()

        def check(*_):
            self.assertTrue(self.browser.sign_out(self.token, scope=_SCOPE))
            return _FACTOR

        with self.assertRaises(PermissionError):
            self.resume(sequence, check=check)
        self.assertNotIn("remembered_browsers", self.store.load()[1])
        self.assertEqual(self.store.load()[1]["sessions"], {})

    def test_explicit_signout_preserves_local_launcher_signout_rule(self):
        launcher = LocalAccounts(self.rights, verified_os_identity=lambda: ("synthetic", "subject"))
        launcher.link_os("test-reader", _PASSWORD)
        self.enroll()
        self.assertTrue(self.browser.sign_out(self.token, scope=_SCOPE))
        with self.assertRaises(PermissionError):
            launcher.sign_in_from_os()
        with self.assertRaises(PermissionError):
            self.sequence()

    def test_confirmed_signout_revokes_a_concurrently_resumed_session(self):
        self.enroll()
        new = []
        sequence = self.sequence()
        commit = self.store.commit

        def resume_then_commit(*args, **kwargs):
            if not new:
                with patch.object(self.store, "commit", commit):
                    new.append(self.resume(sequence)[0])
            return commit(*args, **kwargs)

        with patch.object(self.store, "commit", side_effect=resume_then_commit):
            self.assertTrue(self.browser.sign_out(self.token, scope=_SCOPE))
        with self.assertRaises(PermissionError):
            self.rights.session(new[0])
        self.assertNotIn("remembered_browsers", self.store.load()[1])

    def test_device_removal_is_owner_scoped_and_leaves_independent_session(self):
        self.enroll()
        sequence = self.sequence()
        resumed, _, _ = self.resume(sequence)
        self.accounts.provision("different-reader", "Different Reader", _PASSWORD)
        foreign = self.accounts.sign_in("different-reader", _PASSWORD)
        self.assertFalse(self.browser.revoke(foreign, _DEVICE, scope=_SCOPE))
        self.assertFalse(self.browser.revoke(foreign, "f" * 32, scope=_SCOPE))
        independent = self.accounts.sign_in("test-reader", _PASSWORD)
        self.assertTrue(self.browser.revoke(independent, _DEVICE, scope=_SCOPE))
        self.assertFalse(self.browser.revoke(independent, _DEVICE, scope=_SCOPE))
        with self.assertRaises(PermissionError):
            self.rights.session(resumed)
        self.assertEqual(self.rights.session(independent)[0], self.actor)

    def test_end_other_session_removes_grant_before_first_restart(self):
        self.enroll()
        current = self.accounts.sign_in("test-reader", _PASSWORD)
        self.assertTrue(self.browser.revoke_session(current, self.token))
        with self.assertRaises(PermissionError):
            self.rights.session(self.token)
        with self.assertRaises(PermissionError):
            self.sequence()
        self.assertEqual(self.rights.session(current)[0], self.actor)

    def test_end_other_session_removes_concurrently_resumed_grant(self):
        self.enroll()
        current = self.accounts.sign_in("test-reader", _PASSWORD)
        sequence = self.sequence()
        commit = self.store.commit
        resumed = []

        def resume_then_commit(*args, **kwargs):
            if not resumed:
                with patch.object(self.store, "commit", commit):
                    resumed.append(self.resume(sequence)[0])
            return commit(*args, **kwargs)

        with patch.object(self.store, "commit", side_effect=resume_then_commit):
            self.assertTrue(self.browser.revoke_session(current, self.token))
        with self.assertRaises(PermissionError):
            self.rights.session(resumed[0])
        self.assertNotIn("remembered_browsers", self.store.load()[1])
        self.assertEqual(self.rights.session(current)[0], self.actor)

    def test_end_all_other_sessions_preserves_only_current_grant(self):
        self.enroll()
        dormant = self.accounts.sign_in("test-reader", _PASSWORD)
        self.browser.enroll(dormant, reference="1" * 32, scope="2" * 64, factor=_FACTOR,
                            key_fingerprint="3" * 64, expires_at=40_800.0, verified_until=12_120.0)
        self.rights.sign_out(dormant)  # An idle portal instance evicted this device's session.
        other = self.accounts.sign_in("test-reader", _PASSWORD)
        self.browser.enroll(other, reference="4" * 32, scope="5" * 64, factor=_FACTOR,
                            key_fingerprint="6" * 64, expires_at=40_800.0, verified_until=12_120.0)
        sequence = self.browser.sequence("4" * 32, scope="5" * 64, key_fingerprint="6" * 64)
        generation, state = self.store.load()
        invalidate_remembered_browsers(state, self.actor, keep_token=self.token)
        resumed, _, _ = self.browser.resume("4" * 32, scope="5" * 64, key_fingerprint="6" * 64,
                                            sequence=sequence, verified_until=self.now + 30,
                                            check=lambda *_: _FACTOR)
        with self.assertRaises(StaleGeneration):
            self.store.commit(generation, state)
        generation, state = self.store.load()
        invalidate_remembered_browsers(state, self.actor, keep_token=self.token)
        self.store.commit(generation, state)
        self.assertEqual(set(self.store.load()[1]["remembered_browsers"]), {_DEVICE})
        with self.assertRaises(PermissionError):
            self.rights.session(resumed)
        self.assertEqual(self.rights.session(self.token)[0], self.actor)
        self.assertEqual(self.resume(self.sequence())[1], self.now)

    def test_credential_change_and_block_cannot_revive_remembered_browser(self):
        self.enroll()
        generation, state = self.store.load()
        state["local_accounts"][self.actor]["login"] = "new-reader"
        self.store.commit(generation, state)
        with self.assertRaises(PermissionError):
            self.sequence()
        generation, state = self.store.load()
        invalidate_remembered_browsers(state, self.actor)
        state["local_accounts"][self.actor]["login"] = "test-reader"
        self.store.commit(generation, state)
        self.token = self.accounts.sign_in("test-reader", _PASSWORD)
        self.enroll()
        self.accounts.provision("synthetic-admin", "Synthetic Admin", _PASSWORD, first=False)
        generation, state = self.store.load()
        for account in state["local_accounts"].values():
            if account["login"] == "synthetic-admin":
                account["administrator"] = True
        self.store.commit(generation, state)
        self.assertTrue(self.accounts.block("test-reader", admin=("synthetic-admin", _PASSWORD)))
        generation, state = self.store.load()
        state["blocked_actors"].remove(self.actor)
        self.store.commit(generation, state)
        with self.assertRaises(PermissionError):
            self.sequence()
