import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from craft_app.service import Rights, Catalog, source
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

    def test_lost_grant_does_not_revive_with_later_regrant(self):
        self.rights.change("reader", [])
        self.rights.change("reader", ["Süd"])
        self.assertEqual(self.catalog.search(self.token, "SUED-417", "exact")["hits"], [])
        fresh = self.rights.issue("reader")
        self.assertEqual(len(self.catalog.search(fresh, "SUED-417", "exact")["hits"]), 1)

    def test_access_revoked_before_output(self):
        def revoke(step):
            if step == "before_output":
                self.rights.change("reader", [])
        self.catalog.checkpoint = revoke
        with self.assertRaises(PermissionError):
            self.catalog.search(self.token, "SUED-417", "exact")

    def test_snapshot_without_authority_stays_closed(self):
        key = bytes(range(32))
        self.catalog.export(self.root / "backup", key)
        empty = Catalog(Store(), Rights(Store()), self.root)
        with self.assertRaises(PermissionError):
            empty.restore(self.root / "backup", key, watermark=1)
        self.assertEqual(empty.db.load(), (0, {}))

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
