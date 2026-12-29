"""Protected watched completion and acknowledgement with synthetic local inputs."""

from dataclasses import replace
from hashlib import sha256
from importlib.util import find_spec
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from craft_app.archive import ArchiveService, ArchiveUnavailable
from craft_app.archive_watched_producer import WatchedCompletionArea, WatchedProducer
from craft_app.service import Rights
from craft_app.store import Store
from craft_shared.request import RequestScope


@unittest.skipUnless(
    find_spec("craft_archive") and find_spec("craft_archive.watched"),
    "Optional Archive wheel with watched intake required",
)
class WatchedProducerTests(unittest.TestCase):
    def setUp(self):
        from craft_archive.intake import Assignment
        from craft_archive.transfer import inspect_source
        from craft_archive.watched import WatchedJournal

        self.root = Path(self.enterContext(TemporaryDirectory(prefix="craft-watched-producer-"))).resolve() / "private"
        if os.name == "nt":
            from test_local_install_starter import create_windows_fixture

            create_windows_fixture(self.root)
        else:
            self.root.mkdir(mode=0o700)
        for name in ("source", "completion", "journal"):
            (self.root / name).mkdir(mode=0o700)
        (self.root / "completion" / "completion.lock").touch(mode=0o600)
        (self.root / "journal" / "intake.lock").touch(mode=0o600)
        self.path = self.root / "source" / "packet.dat"
        self.path.touch(mode=0o600)
        self.content = b"explicitly completed synthetic delivery"
        self.path.write_bytes(self.content)
        self.revision, self.stamp = inspect_source(self.path, authorize=lambda: True)
        self.assignment = Assignment(uuid4().hex, self.path, "confirmed-rule", self.revision, mode="watched")
        self.area = WatchedCompletionArea.bind(self.root / "completion")
        self.original = self.area.directory / "completed.json"
        self.journal = WatchedJournal.bind(self.root / "journal")
        self.owner = uuid4().hex
        self.store = Store()
        self.rights = Rights(self.store)
        self.rights.change(self.owner, [])
        self.issuer = self.store.load()[1]["issuer"]
        self.service = ArchiveService(self.store, self.issuer, self.path.parent)
        inspect = self.service.bind_watched(self.assignment)
        self.rights.change(self.owner, [inspect])
        self.token = self.rights.issue(self.owner)
        self.producer = self.reopen()

    def reopen(self, *, service=None, assignment=None):
        return WatchedProducer(service or self.service, assignment or self.assignment, self.owner, self.area)

    def finish(self, *, revision=None, stamp=None, token=None):
        with RequestScope() as scope:
            return self.producer.finish(token or self.token, scope, revision=revision or self.revision,
                                        source_stamp=self.stamp if stamp is None else stamp)

    def acknowledge(self, *, service=None, reconcile=False):
        with RequestScope() as scope:
            return (service or self.service).acknowledge_watched(
                self.token, self.assignment.key, scope, journal=self.journal,
                pin_completion=self.producer.pin_completion, reconcile=reconcile,
            )

    def test_explicit_finish_and_lost_reply_recover_without_second_publication(self):
        from craft_archive import transfer

        with self.assertRaises(ArchiveUnavailable):
            self.acknowledge()
        with self.assertRaises(ArchiveUnavailable):
            self.finish(revision=sha256(self.content[:4]).hexdigest())
        self.assertFalse(self.original.exists())
        publish = transfer._replace_record

        def publish_without_reply(*args):
            publish(*args)
            raise OSError("synthetic lost finish reply")

        with patch.object(transfer, "_replace_record", publish_without_reply):
            with self.assertRaises(ArchiveUnavailable):
                self.finish()
        before = (self.original.stat().st_ino, self.original.read_bytes())
        self.producer = self.reopen()
        self.assertFalse(self.finish())
        self.assertEqual((self.original.stat().st_ino, self.original.read_bytes()), before)
        accepted = self.acknowledge()
        self.assertTrue(accepted["new"])
        self.producer = self.reopen()
        self.assertEqual(self.acknowledge(reconcile=True), accepted | {"new": False})
        self.assertEqual(self.path.read_bytes(), self.content)
        self.assertEqual(len(list(self.journal.directory.glob("intake-*.json"))), 1)

    def test_new_process_reads_completion_without_grant_and_new_service_cannot_acknowledge(self):
        self.assertTrue(self.finish())
        before = self.store.load()
        code = """
import json
from pathlib import Path
import sys
sys.path.insert(0,sys.argv[1])
from craft_app.archive import ArchiveService
from craft_app.archive_watched_producer import WatchedCompletionArea, WatchedProducer
from craft_app.store import Store
from craft_archive.intake import Assignment
source, directory, identity, lock_stamp, ref, revision, owner, issuer = json.load(sys.stdin)
store = Store()
store.commit(0, {"issuer": issuer})
path = Path(source)
service = ArchiveService(store, issuer, path.parent)
assignment = Assignment(ref, path, "confirmed-rule", revision, mode="watched")
producer = WatchedProducer(service, assignment, owner,
                           WatchedCompletionArea(Path(directory), tuple(identity), tuple(lock_stamp)))
with producer.pin_completion(ref) as read:
    result = read()
    print(json.dumps([result.assignment.revision, result.source_stamp]))
"""
        import craft_app.archive

        src = str(Path(craft_app.archive.__file__).resolve().parents[1])
        request = [str(self.path), str(self.area.directory), self.area.identity, self.area.lock_stamp,
                   self.assignment.key, self.revision, self.owner, self.issuer]
        child = subprocess.run([sys.executable, "-IB", "-c", code, src], input=json.dumps(request),
                               text=True, capture_output=True, check=True, timeout=30)
        self.assertEqual(json.loads(child.stdout), [self.revision, list(self.stamp)])
        restarted = ArchiveService(self.store, self.issuer, self.path.parent)
        self.producer = self.reopen(service=restarted)
        with self.assertRaises(ArchiveUnavailable):
            self.acknowledge(service=restarted, reconcile=True)
        with self.assertRaises(ArchiveUnavailable):
            self.finish()
        self.assertEqual(self.store.load(), before)
        self.assertEqual(list(self.journal.directory.glob("intake-*.json")), [])

    def test_revocation_does_not_republish_or_return_receipt(self):
        self.assertTrue(self.finish())
        self.acknowledge()
        saved = self.original.read_bytes()
        self.rights.change(self.owner, [])
        with self.assertRaises(ArchiveUnavailable):
            self.finish()
        with self.assertRaises(ArchiveUnavailable):
            self.acknowledge(reconcile=True)
        self.assertEqual(self.original.read_bytes(), saved)
        self.assertEqual(self.path.read_bytes(), self.content)

    def test_replacement_and_conflicting_binding_reject_existing_original(self):
        self.assertTrue(self.finish())
        saved = self.original.read_bytes()
        self.producer = self.reopen(assignment=replace(self.assignment, rule="another-rule"))
        with self.assertRaises(ArchiveUnavailable):
            self.acknowledge()
        self.producer = self.reopen()
        replacement = self.path.with_suffix(".tmp")
        replacement.touch(mode=0o600)
        replacement.write_bytes(self.content)
        replacement.replace(self.path)
        with self.assertRaises(ArchiveUnavailable):
            self.finish()
        with self.assertRaises(ArchiveUnavailable):
            self.acknowledge()
        self.assertEqual(self.original.read_bytes(), saved)
        self.assertEqual(list(self.journal.directory.glob("intake-*.json")), [])

    def test_foreign_token_cannot_finish_owner_binding(self):
        other = uuid4().hex
        grant = self.service._watched[self.assignment.key][1]
        self.rights.change(other, [grant])
        with self.assertRaises(ArchiveUnavailable):
            self.finish(token=self.rights.issue(other))
        self.assertFalse(self.original.exists())

    def test_replaced_completion_lock_cannot_reopen_trusted_area(self):
        self.assertTrue(self.finish())
        lock = self.area.directory / "completion.lock"
        lock.rename(lock.with_suffix(".old"))
        lock.touch(mode=0o600)
        self.producer = self.reopen()
        with self.assertRaises(ArchiveUnavailable):
            self.acknowledge()
        with self.assertRaises(ArchiveUnavailable):
            self.finish()
