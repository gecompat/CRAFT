"""Use the installed Knowledgebase and independent SQLite witness connections."""

import os
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch

from craft_app import knowledge
from craft_app.knowledge import KnowledgeService, bind_authority
from craft_app.service import Catalog, Rights, digest
from craft_app.store import Store

HAS_KNOWLEDGE = find_spec("craft_knowledge") is not None
if HAS_KNOWLEDGE:
    from craft_knowledge.core import Knowledge
    from craft_knowledge.store import Store as KnowledgeStore


@unittest.skipUnless(HAS_KNOWLEDGE, "Optional craft_knowledge module not installed")
class KnowledgeDelivery(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix="craft-knowledge-delivery-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        self.origin = root / "case.txt"
        self.origin.write_bytes(b"Synthetic workshop record")
        self.revision = digest(self.origin.read_bytes())
        self.scope = ("maintenance", "south")
        self.now = 10
        self.authority = Store()
        clock = patch.object(self.authority, "now", side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.rights = Rights(self.authority)
        self.rights.change("reader", ["case"])
        self.rights.change("other", ["case"])
        self.owner = self.authority.load()[1]["issuer"], "reader"
        self.token = self.rights.issue("reader")
        self.other = self.rights.issue("other")
        self.catalog = Catalog(Store(), self.rights, root)
        self.catalog.db.commit(0, {"items": {"case": {
            "file": self.origin.name, "revision": self.revision, "online": True,
        }}})
        self.knowledge_path, self.witness = root / "store.sqlite", root / "witness.sqlite"
        self.store = KnowledgeStore.create(self.knowledge_path, self.witness)
        bind_authority(self.store, self.owner[0])
        self.kb = Knowledge(self.store, clock=lambda: self.now)
        self.kb.grant("reader", *self.scope, "read", "write")
        self.note = self.kb.add("reader", *self.scope, "Check the valve model.",
                                source="case", revision=self.revision, expires=20)
        self.service = KnowledgeService(self.catalog, self.store, *self.scope, clock=lambda: self.now)

    def prepare(self, name="knowledge_open", value=None):
        return self.service.prepare_knowledge_request(self.token, name, value or self.note, owner=self.owner)

    def denied(self, deliver, *, duration=1):
        with self.assertRaises(PermissionError) as error:
            deliver(self.fail, max_duration=duration)
        self.assertEqual(str(error.exception), "Unavailable.")

    def test_owner_projection_and_single_use_without_touching_activity(self):
        original_authority = self.authority.load()
        self.now = 12
        value = {"key": self.note, "text": "Check the valve model."}
        deliver = self.prepare("knowledge_search", "valve")
        self.assertEqual(deliver(lambda result: result, max_duration=1), {"hits": [value]})
        self.denied(deliver)
        self.assertEqual(self.prepare()(lambda result: result, max_duration=1), value)
        self.assertEqual(self.authority.load(), original_authority)
        with self.assertRaisesRegex(PermissionError, "^Unavailable\\.$"):
            self.service.prepare_knowledge_request(self.other, "knowledge_open", self.note, owner=self.owner)
        with self.assertRaisesRegex(PermissionError, "^Unavailable\\.$"):
            self.prepare("knowledge_skills")

    def test_withdrawal_before_handoff_and_reopened_reader(self):
        deliver = self.prepare()
        editor = Knowledge(KnowledgeStore.open(self.knowledge_path, self.witness), clock=lambda: self.now)
        editor.withdraw("reader", self.note)
        self.denied(deliver)
        self.denied(self.prepare("knowledge_search", "valve"), duration=900)
        self.assertEqual(self.prepare("knowledge_search", "valve")(lambda result: result, max_duration=1),
                         {"hits": []})
        with self.assertRaisesRegex(PermissionError, "^Unavailable\\.$"):
            self.prepare()

    def test_live_clock_reserves_claim_permission_and_session_windows(self):
        deliver = self.prepare()
        generation = self.store.generation()
        self.now = 19
        self.denied(deliver)
        self.assertEqual(self.store.generation(), generation)

        self.now = 10
        self.rights.policy("reader", valid_until=13)
        deliver = self.prepare()
        self.now = 12
        self.denied(deliver)

        self.now = 10
        self.rights.policy("reader")
        deliver = self.prepare()
        self.rights.sign_out(self.token)
        self.denied(deliver)

    def test_live_rights_and_independent_release_keep_their_distinction(self):
        self.kb.grant("author", "maintenance", "north", "read", "write", "derive", "share")
        self.kb.grant("author", *self.scope, "approve")
        original = self.kb.add("author", "maintenance", "north", "Private origin",
                               source="case", revision=self.revision)
        release = self.kb.propose("author", original, *self.scope, "Inspect the correct model.")
        self.kb.approve("author", release, reviewed=True)

        deliver = self.prepare()
        self.rights.change("reader", [])
        self.denied(deliver)
        released = self.prepare("knowledge_open", release)
        self.assertEqual(released(lambda value: value, max_duration=1)["key"], release)
        retired = self.prepare("knowledge_open", release)
        self.rights.retire("case")
        self.denied(retired)

    def test_source_boundary_checks_catalog_scope_and_physical_identity(self):
        deliver = self.prepare()
        self.service.customer = "north"
        self.denied(deliver)
        self.service.customer = self.scope[1]
        deliver = self.prepare()
        self.origin.write_bytes(b"Changed workshop record")
        self.denied(deliver)
        self.origin.write_bytes(b"Synthetic workshop record")

        deliver = self.prepare()
        replacement = self.origin.with_suffix(".replacement")
        replacement.write_bytes(self.origin.read_bytes())
        real_pin = self.catalog.db.pinned

        @contextmanager
        def replaced_under_pin():
            os.replace(replacement, self.origin)
            with real_pin() as state:
                yield state

        with patch.object(self.catalog.db, "pinned", replaced_under_pin):
            self.denied(deliver)

        deliver = self.prepare()
        version, metadata = self.catalog.db.load()
        metadata["items"]["case"]["online"] = False
        self.catalog.db.commit(version, metadata)
        self.denied(deliver)

    def test_authority_catalog_and_witness_stay_held_through_the_writer(self):
        deliver = self.prepare()
        attempts = [Event(), Event()]
        finished = [Event(), Event()]

        def revoke():
            attempts[0].set()
            self.rights.change("reader", [])
            finished[0].set()

        def remove():
            attempts[1].set()
            version, metadata = self.catalog.db.load()
            metadata["items"].clear()
            self.catalog.db.commit(version, metadata)
            finished[1].set()

        futures = []
        with ThreadPoolExecutor(2) as pool:
            def writer(value):
                futures.extend((pool.submit(revoke), pool.submit(remove)))
                self.assertTrue(all(attempt.wait(2) for attempt in attempts))
                self.assertFalse(any(done.wait(.05) for done in finished))
                with closing(sqlite3.connect(self.witness, timeout=0)) as rival:
                    with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                        rival.execute("BEGIN IMMEDIATE")
                return value

            self.assertEqual(deliver(writer, max_duration=3)["key"], self.note)
            for future in futures:
                future.result(5)
        with self.assertRaisesRegex(PermissionError, "^Unavailable\\.$"):
            self.prepare()

    def test_expiry_during_final_source_check_is_seen_by_live_clock(self):
        deliver = self.prepare()
        pin, path = self.store.pin_read, knowledge._source_path

        def late_stat(*args):
            self.now = 20
            return path(*args)

        @contextmanager
        def held(expected):
            with pin(expected), patch.object(knowledge, "_source_path", side_effect=late_stat):
                yield

        with patch.object(self.store, "pin_read", held):
            self.denied(deliver)
        self.assertEqual(self.now, 20)

    def test_writer_failure_propagates_after_handoff_and_releases_pins(self):
        failure = OSError("Synthetic transport closed")

        def fail(_):
            raise failure

        with self.assertRaises(OSError) as caught:
            self.prepare()(fail, max_duration=1)
        self.assertIs(caught.exception, failure)
        self.assertEqual(self.prepare()(lambda result: result, max_duration=1)["key"], self.note)
