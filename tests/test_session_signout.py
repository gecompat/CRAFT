"""Synthetic checks for the local rights authority's session sign-out."""

import json
import unittest
from unittest.mock import patch

from craft_app.service import Rights, digest
from craft_app.store import Store


class SessionSignOutTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.rights = Rights(self.store)
        self.rights.change("reader", ["sample"])
        self.rights.change("other", ["other sample"])
        self.token = self.rights.issue("reader")
        self.peer = self.rights.issue("reader")
        self.other = self.rights.issue("other")
        self.catalog = Store()

    def test_removes_only_the_presented_record(self):
        version, initial = self.store.load()
        with self.assertNoLogs(level="DEBUG"):
            self.assertTrue(self.rights.sign_out(self.token))

        current_version, current = self.store.load()
        self.assertEqual(current_version, version + 1)
        del initial["sessions"][digest(self.token.encode())]
        self.assertTrue(current == initial, "Sign-out changed other authority records")
        payload = json.dumps(current)
        self.assertFalse(any(token in payload for token in (self.token, self.peer, self.other)))

        with self.assertRaises(PermissionError):
            self.rights.check(self.token, touch=True)
        self.assertEqual(self.rights.check(self.peer), {"sample"})
        self.assertEqual(self.rights.check(self.other), {"other sample"})

    def test_denial_survives_reloading_serialized_metadata(self):
        self.assertTrue(self.rights.sign_out(self.token))
        _, state = self.store.load()
        serialized = json.dumps(state)

        # Reconstruct a fresh authority from synthetic live metadata.
        reopened = Store()
        reopened.commit(0, json.loads(serialized))
        with self.assertRaises(PermissionError):
            with self.catalog.request(reopened, self.token, action="open"):
                self.fail("A revoked token was admitted after reloading metadata")
        with self.catalog.request(reopened, self.peer, action="open") as request:
            self.assertEqual(request.actor, "reader")

    def test_invalid_missing_and_repeated_sign_out_do_not_write(self):
        fresh = Rights(Store())
        self.assertFalse(fresh.sign_out(self.token))
        self.assertEqual(fresh.store.load(), (0, {}))
        self.assertTrue(self.rights.sign_out(self.token))
        version, _ = self.store.load()
        for token in (None, b"sample", "", "\ud800", "unknown", self.token):
            self.assertFalse(self.rights.sign_out(token))
        self.assertEqual(self.store.load()[0], version)

    def test_sign_out_can_remove_an_expired_record(self):
        with patch.object(self.store, "now", return_value=self.store.now() + 901):
            with self.assertRaises(PermissionError):
                self.rights.check(self.token)
            self.assertTrue(self.rights.sign_out(self.token))
        self.assertFalse(self.rights.sign_out(self.token))

    def test_preserves_active_request_and_rejects_each_new_request(self):
        with self.catalog.request(self.store, self.token, action="search", query="synthetic") as request:
            self.assertTrue(self.rights.sign_out(self.token))
            self.assertEqual(request.actor, "reader")
            self.assertEqual(request.exact(), [])
        for action in ("search", "open", "knowledge"):
            options = {"query": "synthetic"} if action == "search" else {}
            with self.subTest(action=action), self.assertRaises(PermissionError):
                with self.catalog.request(self.store, self.token, action=action, **options):
                    self.fail("A revoked token was admitted")
        with self.catalog.request(self.store, self.peer, action="open") as request:
            self.assertEqual(request.actor, "reader")

    def test_retries_after_a_concurrent_session_touch(self):
        commit = self.store.commit
        touched = self.store.now() + 2
        with patch.object(self.store, "commit", wraps=commit) as update:
            def touch_then_commit(version, state):
                update.side_effect = None
                with self.catalog.request(self.store, self.peer, action="open", clock=lambda: touched):
                    pass
                return commit(version, state)

            update.side_effect = touch_then_commit
            self.assertTrue(self.rights.sign_out(self.token))
            self.assertEqual(update.call_count, 2)

        _, state = self.store.load()
        self.assertEqual(state["sessions"][digest(self.peer.encode())]["last"], touched)
        self.assertNotIn(digest(self.token.encode()), state["sessions"])

    def test_unconfirmed_write_raises_and_leaves_existing_session(self):
        with patch.object(self.store, "commit", side_effect=RuntimeError("Stale generation")) as update:
            with self.assertRaisesRegex(RuntimeError, r"^Could not confirm session removal$"):
                self.rights.sign_out(self.token)
            self.assertEqual(update.call_count, 5)
        self.assertEqual(self.rights.check(self.token), {"sample"})
