import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from craft_app.service import Rights, Catalog, RecoveryControl, source
from craft_app.store import Store
from craft_app.fixtures import write_fixtures


class SyntheticModel:
    """Only for lifecycle tests. Real retrieval quality is checked in the pilot."""

    def encode(self, texts, profile, query=False):
        return [[1.0] + [0.0] * 383 for _ in texts]


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        write_fixtures(self.root)
        self.rights = Rights(Store())
        self.rights.change("reader", ["Süd"])
        self.token = self.rights.issue("reader")
        self.catalog = Catalog(Store(), self.rights, self.root, SyntheticModel())
        self.catalog.ingest("Süd", "sued.pdf")

    def test_expired_and_unknown_session(self):
        for token in ("", "unregistered"):
            with self.assertRaises(PermissionError):
                self.catalog.search(token, "SUED-417", "exact")
        with patch("craft_app.service.time.time", return_value=10**11):
            with self.assertRaises(PermissionError):
                self.catalog.search(self.token, "SUED-417", "exact")

    def test_each_request_uses_current_grants_without_a_new_login(self):
        self.rights.change("reader", [])
        self.assertEqual(self.catalog.search(self.token, "SUED-417", "exact")["hits"], [])
        self.rights.change("reader", ["Süd"])
        self.assertEqual(len(self.catalog.search(self.token, "SUED-417", "exact")["hits"]), 1)
        fresh = self.rights.issue("reader")
        self.assertEqual(len(self.catalog.search(fresh, "SUED-417", "exact")["hits"]), 1)

    def test_access_revoked_before_output_applies_to_the_next_request(self):
        def revoke(step):
            if step == "before_output":
                self.rights.change("reader", [])
        self.catalog.checkpoint = revoke
        hits = self.catalog.search(self.token, "SUED-417", "exact")["hits"]
        self.assertEqual([h["document"] for h in hits], ["Süd"])
        self.catalog.checkpoint = lambda step: None
        self.assertFalse(self.catalog.search(self.token, "SUED-417", "exact")["hits"])
        with self.assertRaises(PermissionError):
            self.catalog.open(self.token, hits[0]["anchor"])

    def test_snapshot_without_authority_stays_closed(self):
        key = bytes(range(32))
        self.catalog.export(self.root / "backup", key)
        empty = Catalog(Store(), Rights(Store()), self.root)
        with self.assertRaises(PermissionError):
            empty.restore(self.root / "backup", key, control=None)
        self.assertEqual(empty.db.load(), (0, {}))

    def recovery_fixture(self):
        self.key = os.urandom(32)
        self.other = os.urandom(32)
        self.backup = self.root / "backup"
        self.catalog.export(self.backup, self.key)
        self.control = self.catalog.confirm(self.backup, self.key, self.root / "proof", self.other)

    def denied(self, rights, control):
        target = Catalog(Store(), rights, self.root)
        with self.assertRaises(PermissionError):
            target.restore(self.backup, self.key, control=control)
        self.assertEqual(target.db.load(), (0, {}))

    def test_equal_revision_does_not_prove_authority_or_scope(self):
        self.recovery_fixture()
        self.denied(Rights(Store()), self.control)
        foreign = Rights(Store())
        foreign.change("reader", ["Süd"])
        self.denied(foreign, self.control)
        different = Rights(Store())
        state = self.control.read()["rights"]
        state["grants"]["reader"].append("Other")
        different.store.commit(0, state)
        self.denied(different, self.control)

    def test_retirement_rejects_old_catalog_and_old_confirmation(self):
        self.catalog.ingest("Other", "sued.pdf")
        self.recovery_fixture()
        self.catalog.remove("Other")
        self.denied(self.rights, self.control)
        with self.assertRaises(PermissionError):
            self.catalog.confirm(self.backup, self.key, self.root / "stale", self.other)
        new = self.root / "new"
        self.catalog.export(new, self.key)
        current = self.catalog.confirm(new, self.key, self.root / "fresh", self.other)
        self.denied(self.rights, current)
        with self.assertRaises(PermissionError):
            self.catalog.ingest("Other", "sued.pdf")
        with self.assertRaises(PermissionError):
            self.rights.change("reader", ["Other"])
        replay = RecoveryControl(self.control.directory, self.other, current.receipt)
        empty = Rights(Store())
        with self.assertRaises(PermissionError):
            empty.recover(replay)
        self.assertEqual(empty.store.load(), (0, {}))

    def test_recover_current_grants_without_sessions(self):
        self.recovery_fixture()
        self.rights.change("reader", [])
        self.denied(self.rights, self.control)
        latest = self.catalog.confirm(self.backup, self.key, self.root / "latest", self.other)
        recovered = Rights(Store())
        recovered.recover(latest)
        with self.assertRaises(ValueError):
            recovered.recover(latest)
        with self.assertRaises(PermissionError):
            recovered.check(self.token)
        token = recovered.issue("reader")
        target = Catalog(Store(), recovered, self.root)
        target.restore(self.backup, self.key, control=latest)
        self.assertEqual(target.search(token, "SUED-417", "exact")["hits"], [])

    def test_revocation_during_file_validation_prevents_publication(self):
        self.recovery_fixture()

        def revoke(root, name):
            self.rights.change("reader", [])
            return source(root, name)

        with patch("craft_app.service.source", side_effect=revoke):
            self.denied(self.rights, self.control)

    def test_separate_control_key_required(self):
        self.recovery_fixture()
        with self.assertRaises(ValueError):
            self.catalog.confirm(self.backup, self.key, self.root / "bad", self.key)
        self.denied(self.rights, RecoveryControl(self.control.directory, self.key,
                                                 self.control.receipt))

    def test_new_source_cannot_replace_old_anchor(self):
        anchor = self.catalog.search(self.token, "SUED-417", "exact")["hits"][0]["anchor"]
        (self.root / "sued.pdf").write_bytes((self.root / "nord.pdf").read_bytes())
        with self.assertRaises(PermissionError):
            self.catalog.open(self.token, anchor)
        self.catalog.check_sources()
        self.assertFalse(self.catalog.search(self.token, "SUED-417", "exact")["hits"])

    def test_no_cross_root_or_credential_export(self):
        for bad in ("../foreign", r"..\file", "/root", "file:stream", "absent.pdf"):
            with self.assertRaises(ValueError):
                source(self.root, bad)
        metadata = repr(self.catalog.db.load())
        for excluded in (str(self.root), self.token, "%PDF"):
            self.assertNotIn(excluded, metadata)

    def test_unauthorized_profile_does_not_leak_through_coverage(self):
        self.catalog.switch("B")
        self.catalog.ingest("Private", "sued.pdf")
        self.catalog.available.remove("B")
        response = self.catalog.search(self.token, "SUED-417")
        self.assertFalse(response["partial"])
        self.assertEqual([x["document"] for x in response["hits"]], ["Süd"])

    def test_source_guard_blocks_background_processing(self):
        with self.assertRaises(PermissionError):
            self.catalog.ingest("Private", "sued.pdf", guard=lambda: False)
        self.assertNotIn("Private", self.catalog.db.load()[1]["items"])
