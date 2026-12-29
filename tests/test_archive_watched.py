"""A synthetic finalized raw input through CRAFT and the installed Archive journal."""

from contextlib import contextmanager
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
from craft_app.archive_watched import WatchedCompletion
from craft_app.service import Rights
from craft_app.store import Store
from craft_shared.request import RequestScope


class _ProducerFixture:
    """A synthetic delivery whose final record is independent of the consumer."""

    def __init__(self, path, item, owner):
        self.path, self.item, self.owner = path, item, owner

    def finish(self):
        from craft_archive.transfer import inspect_source

        revision, stamp = inspect_source(self.item.source, authorize=lambda: True)
        if revision != self.item.revision:
            raise ValueError("Synthetic delivery incomplete")
        raw = json.dumps([self.item.key, self.owner, self.item.rule, revision, stamp])
        with self.path.open("x", encoding="ascii") as output:
            output.write(raw)

    @contextmanager
    def pin(self, reference):
        from craft_archive.transfer import _read_only_file_lock

        if reference != self.item.key or not self.path.exists():
            yield lambda: None
            return
        with _read_only_file_lock(self.path.with_suffix(".lock")) as held:
            def read():
                held()
                key, owner, rule, revision, stamp = json.loads(self.path.read_bytes())
                return WatchedCompletion(replace(self.item, key=key, rule=rule, revision=revision), owner,
                                         tuple(stamp))
            yield read


def _session(store, item, owner):
    rights = Rights(store)
    service = ArchiveService(store, store.load()[1]["issuer"], item.source.parent)
    grant = service.bind_watched(item)
    rights.change(owner, [grant])
    return service, rights.issue(owner)


def _interrupted_receipt():
    from craft_archive import transfer
    from craft_archive.intake import Assignment
    from craft_archive.watched import WatchedJournal

    root, key, revision, owner, state, identity, lock_stamp = json.load(sys.stdin)
    root = Path(root)
    item = Assignment(key, root / "incoming" / "packet.dat", "rule-1", revision, mode="watched")
    journal = WatchedJournal(root / "journal", tuple(identity), tuple(lock_stamp))
    producer = _ProducerFixture(root / "finished.json", item, owner)
    store = Store()
    store.commit(0, state)
    service, token = _session(store, item, owner)
    publish = transfer._replace_record

    def publish_then_exit(*args):
        publish(*args)
        os._exit(73)

    transfer._replace_record = publish_then_exit
    with RequestScope() as scope:
        service.acknowledge_watched(token, key, scope, journal=journal, pin_completion=producer.pin)
    raise AssertionError("The simulated producer reply was not interrupted")


@unittest.skipUnless(
    find_spec("craft_archive") and find_spec("craft_archive.watched"),
    "Optional Archive wheel with watched intake required",
)
class WatchedCallerTests(unittest.TestCase):
    def setUp(self):
        from craft_archive.intake import Assignment
        from craft_archive.watched import WatchedJournal

        self.root = Path(self.enterContext(TemporaryDirectory(prefix="craft-watched-"))).resolve()
        for name in ("incoming", "journal", "out"):
            (self.root / name).mkdir(mode=0o700)
        (self.root / "journal" / "intake.lock").touch(mode=0o600)
        self.journal = WatchedJournal.bind(self.root / "journal")
        self.raw = b"synthetic complete delivery"
        self.path = self.root / "incoming" / "packet.dat"
        self.path.write_bytes(self.raw)
        self.item = Assignment(uuid4().hex, self.path, "rule-1", sha256(self.raw).hexdigest(),
                               mode="watched")
        self.owner = uuid4().hex
        (self.root / "finished.lock").touch(mode=0o600)
        self.producer = _ProducerFixture(self.root / "finished.json", self.item, self.owner)
        self.store = Store()
        self.rights = Rights(self.store)
        self.rights.change(self.owner, [])
        self.base_state = self.store.load()[1]
        self.service, self.token = _session(self.store, self.item, self.owner)

    def call(self, *, reference=None, token=None, reconcile=False):
        with RequestScope() as scope:
            return self.service.acknowledge_watched(
                token or self.token, self.item.key if reference is None else reference, scope,
                journal=self.journal, pin_completion=self.producer.pin, reconcile=reconcile,
            )

    def receipts(self):
        return list(self.journal.directory.glob("intake-*.json"))

    def test_missing_and_incomplete_finish_leave_no_archive_receipt(self):
        self.path.write_bytes(self.raw[:5])
        with self.assertRaises(ValueError):
            self.producer.finish()
        with self.assertRaises(ArchiveUnavailable):
            self.call()
        self.path.write_bytes(self.raw)
        with self.assertRaises(ArchiveUnavailable):
            self.call(reconcile=True)
        self.assertEqual(self.receipts(), [])
        self.assertEqual(list((self.root / "out").iterdir()), [])

    def test_completed_source_is_acknowledged_without_filing(self):
        self.producer.finish()
        result = self.call()
        self.assertEqual(set(result), {"reference", "new"})
        self.assertTrue(result["new"])
        self.assertEqual(self.call(reconcile=True), result | {"new": False})
        self.assertEqual(self.path.read_bytes(), self.raw)
        self.assertEqual(list((self.root / "out").iterdir()), [])
        self.assertEqual(len(self.receipts()), 1)

    def test_lost_reply_and_fresh_session_recheck_the_same_receipt(self):
        self.producer.finish()
        code = ("import sys; sys.path[:0] = sys.argv[1:]; "
                "from test_archive_watched import _interrupted_receipt; _interrupted_receipt()")
        import craft_app.archive

        source_tree = str(Path(craft_app.archive.__file__).resolve().parents[1])
        payload = [str(self.root), self.item.key, self.item.revision, self.owner, self.base_state,
                   self.journal.identity, self.journal.lock_stamp]
        child = subprocess.run([sys.executable, "-IB", "-c", code, source_tree,
                                str(Path(__file__).resolve().parent)], input=json.dumps(payload),
                               text=True, capture_output=True, timeout=30)
        self.assertEqual(child.returncode, 73, child.stderr)
        self.assertEqual(child.stdout, "")
        [record] = self.receipts()
        saved = record.read_bytes()
        self.service, self.token = _session(self.store, self.item, self.owner)
        confirmed = self.call(reconcile=True)
        self.assertEqual(confirmed, {"reference": json.loads(saved)["receipt"], "new": False})
        self.rights.change(self.owner, [])
        with self.assertRaises(ArchiveUnavailable) as revoked:
            self.call(reconcile=True)
        with self.assertRaises(ArchiveUnavailable) as missing:
            self.call(reference=uuid4().hex, reconcile=True)
        self.assertEqual(str(revoked.exception), str(missing.exception))
        self.assertEqual(self.receipts(), [record])
        self.assertEqual(record.read_bytes(), saved)

    def test_closed_scope_at_final_clock_withholds_receipt(self):
        from craft_archive.watched import WatchedIntake

        self.producer.finish()
        pin = self.store.pinned_with_clock
        observe = WatchedIntake.observe
        armed = False
        reads_after_observe = 0

        def observe_then_arm(*args):
            nonlocal armed
            result = observe(*args)
            armed = True
            return result

        with RequestScope() as scope:
            @contextmanager
            def pin_with_closing_clock():
                with pin() as (generation, state, clock):
                    def current():
                        nonlocal reads_after_observe
                        if armed:
                            reads_after_observe += 1
                            if reads_after_observe == 2:
                                scope.close()
                        return clock()

                    yield generation, state, current

            with (
                patch.object(self.store, "pinned_with_clock", pin_with_closing_clock),
                patch.object(WatchedIntake, "observe", observe_then_arm),
            ):
                with self.assertRaises(ArchiveUnavailable) as denied:
                    self.service.acknowledge_watched(self.token, self.item.key, scope, journal=self.journal,
                                                     pin_completion=self.producer.pin)
        self.assertEqual(reads_after_observe, 2)
        self.assertEqual(self.service.diagnostic(denied.exception.reference).cause, "scope")
        self.assertEqual(len(self.receipts()), 1)
        self.assertFalse(self.call(reconcile=True)["new"])

    def test_closed_scope_at_journal_publication_leaves_no_receipt(self):
        from craft_archive import transfer

        self.producer.finish()
        pin = self.store.pinned_with_clock
        publish = transfer._replace_record
        authorizing_publish = False
        reads_before_publish = 0

        def publish_with_final_check(path, record, identity, check):
            checks = 0

            def check_before_replace():
                nonlocal checks, authorizing_publish
                checks += 1
                authorizing_publish = checks == 2
                check()

            publish(path, record, identity, check_before_replace)

        with RequestScope() as scope:
            @contextmanager
            def pin_with_closing_clock():
                with pin() as (generation, state, clock):
                    def current():
                        nonlocal reads_before_publish
                        if authorizing_publish:
                            reads_before_publish += 1
                            if reads_before_publish == 4:
                                scope.close()
                        return clock()

                    yield generation, state, current

            with (
                patch.object(self.store, "pinned_with_clock", pin_with_closing_clock),
                patch.object(transfer, "_replace_record", publish_with_final_check),
            ):
                with self.assertRaises(ArchiveUnavailable):
                    self.service.acknowledge_watched(self.token, self.item.key, scope, journal=self.journal,
                                                     pin_completion=self.producer.pin)
        self.assertEqual(reads_before_publish, 4)
        self.assertEqual(self.receipts(), [])

    def test_closed_scope_during_producer_release_withholds_receipt(self):
        self.producer.finish()

        with RequestScope() as scope:
            @contextmanager
            def close_after_release(reference):
                with self.producer.pin(reference) as current:
                    yield current
                scope.close()

            with self.assertRaises(ArchiveUnavailable) as denied:
                self.service.acknowledge_watched(self.token, self.item.key, scope, journal=self.journal,
                                                 pin_completion=close_after_release)
        self.assertEqual(self.service.diagnostic(denied.exception.reference).cause, "scope")
        self.assertEqual(len(self.receipts()), 1)
        self.assertFalse(self.call(reconcile=True)["new"])

    def test_replaced_source_and_wrong_rule_cannot_reuse_finish(self):
        self.producer.finish()
        other_rule = replace(self.item, rule="rule-2")
        self.service, self.token = _session(self.store, other_rule, self.owner)
        with self.assertRaises(ArchiveUnavailable):
            self.call()
        self.service, self.token = _session(self.store, self.item, self.owner)
        replacement = self.path.with_suffix(".tmp")
        replacement.write_bytes(self.raw)
        replacement.replace(self.path)
        with self.assertRaises(ArchiveUnavailable):
            self.call()
        self.assertEqual(self.receipts(), [])
