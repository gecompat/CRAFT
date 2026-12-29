"""Restart a watched binding on a persistent synthetic Authority without granting rights."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from hashlib import sha256
from importlib.util import find_spec
import json
import os
from pathlib import Path
from queue import Queue
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, get_ident
import unittest
from unittest.mock import patch
from uuid import uuid4

from craft_app.archive import ArchiveService, ArchiveUnavailable
from craft_app.archive_watched_binding import WatchedBindingOriginal, WatchedInspectAddOriginal, WatchedPreGrantOriginal
from craft_app.archive_watched_producer import WatchedCompletionArea, WatchedProducer
from craft_app.service import Rights
from craft_app.store import Store, StaleGeneration
from craft_shared.request import RequestScope


class _TestAuthority(Store):
    """Use one SQLite fixture row across processes, with the CRAFT Authority contract."""

    def __init__(self, path, *, initialize=False):
        super().__init__()
        self._fixture = path
        self._database, self._runtime = "synthetic-watched-authority", "authority"
        if initialize:
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("CREATE TABLE authority (id TEXT, generation INTEGER, payload TEXT)")
                db.execute("INSERT INTO authority VALUES (?, 0, '{}')", (str(uuid4()),))
        with closing(self._open()) as db:
            (self._identity,) = db.execute("SELECT id FROM authority").fetchone()

    def _open(self):
        return sqlite3.connect(self._fixture.as_uri() + "?mode=rw", uri=True)

    def _fixture_row(self, db):
        generation, payload = db.execute("SELECT generation, payload FROM authority WHERE id=?",
                                         (self._identity,)).fetchone()
        return generation, json.loads(payload)

    def load(self):
        with closing(self._open()) as db:
            return self._fixture_row(db)

    def commit(self, version, state, *, valid_during=None):
        assert valid_during is None
        with closing(self._open()) as db, db:
            updated = db.execute("UPDATE authority SET generation=generation+1, payload=? WHERE id=? AND generation=?",
                                 (json.dumps(state), self._identity, version))
            if updated.rowcount != 1:
                raise StaleGeneration("Synthetic generation changed")
        return version + 1

    @contextmanager
    def pinned_with_clock(self):
        with closing(self._open()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            generation, state = self._fixture_row(db)
            yield generation, state, self.now


def _worker():
    from craft_archive.intake import Assignment
    from craft_archive.watched import WatchedJournal

    root, options, mode = json.load(sys.stdin)
    root = Path(root)
    store = _TestAuthority(root / "authority.sqlite")
    owner, issuer = options["owner"], options["issuer"]
    service = ArchiveService(store, issuer, root / "incoming")
    assignment = Assignment(options["key"], root / "incoming" / "packet.dat", "rule-1", options["revision"],
                            mode="watched")
    area = WatchedCompletionArea(root / "completion", tuple(options["area"]), tuple(options["area_lock"]))
    journal = WatchedJournal(root / "journal", tuple(options["journal"]), tuple(options["journal_lock"]))
    producer = WatchedProducer(service, assignment, owner, area)
    approval = WatchedBindingOriginal(options["approval"], tuple(options["approval_stamp"]))
    token = Rights(store).issue(owner)
    try:
        with RequestScope() as scope:
            producer.restore_binding(token, scope, approval)
        with RequestScope() as scope:
            result = service.acknowledge_watched(token, assignment.key, scope, journal=journal,
                                                 pin_completion=producer.pin_completion, reconcile=mode != "lost")
        if mode == "lost":
            assert result["new"]
            os._exit(73)
        print(json.dumps(result))
    except ArchiveUnavailable as denied:
        print(json.dumps({"denied": str(denied)}))


@unittest.skipUnless(
    find_spec("craft_archive") and find_spec("craft_archive.watched"),
    "Optional Archive wheel with watched intake required",
)
class WatchedRebindTests(unittest.TestCase):
    def setUp(self):
        from craft_archive.intake import Assignment
        from craft_archive.transfer import inspect_source
        from craft_archive.watched import WatchedJournal

        self.root = Path(self.enterContext(TemporaryDirectory(prefix="craft-watched-rebind-"))).resolve() / "private"
        if os.name == "nt":
            from test_local_install_starter import create_windows_fixture

            create_windows_fixture(self.root)
        else:
            self.root.mkdir(mode=0o700)
        for name in ("incoming", "completion", "journal"):
            (self.root / name).mkdir(mode=0o700)
        (self.root / "completion" / "completion.lock").touch(mode=0o600)
        (self.root / "journal" / "intake.lock").touch(mode=0o600)
        self.source = self.root / "incoming" / "packet.dat"
        self.source.touch(mode=0o600)
        self.raw = b"synthetic durable watched input"
        self.source.write_bytes(self.raw)
        revision, self.source_stamp = inspect_source(self.source, authorize=lambda: True)
        self.assignment = Assignment(uuid4().hex, self.source, "rule-1", revision, mode="watched")
        self.area = WatchedCompletionArea.bind(self.root / "completion")
        self.journal = WatchedJournal.bind(self.root / "journal")
        self.path = self.area.directory / "binding.json"
        self.owner = uuid4().hex
        self.store = _TestAuthority(self.root / "authority.sqlite", initialize=True)
        self.rights = Rights(self.store)
        self.rights.change(self.owner, [])
        self.issuer = self.store.load()[1]["issuer"]
        self.service = ArchiveService(self.store, self.issuer, self.source.parent)
        self.label = self.service.bind_watched(self.assignment)
        self.rights.change(self.owner, [self.label])
        self.token = self.rights.issue(self.owner)
        self.producer = self.reopen()

    def reopen(self, *, store=None):
        service = ArchiveService(store or self.store, self.issuer, self.source.parent)
        return WatchedProducer(service, self.assignment, self.owner, self.area)

    def seal(self):
        initial = WatchedProducer(self.service, self.assignment, self.owner, self.area)
        with RequestScope() as scope:
            approval = initial.seal_binding(self.token, scope)
        with RequestScope() as scope:
            initial.finish(self.token, scope, revision=self.assignment.revision, source_stamp=self.source_stamp)
        return approval

    def restore(self, approval, *, producer=None, token=None):
        with RequestScope() as scope:
            (producer or self.producer).restore_binding(token or self.token, scope, approval)

    def child(self, approval, mode):
        options = {
            "owner": self.owner, "issuer": self.issuer, "key": self.assignment.key,
            "revision": self.assignment.revision, "area": self.area.identity, "area_lock": self.area.lock_stamp,
            "journal": self.journal.identity, "journal_lock": self.journal.lock_stamp,
            "approval": approval.digest, "approval_stamp": approval.stamp,
        }
        import craft_app.archive

        src = str(Path(craft_app.archive.__file__).resolve().parents[1])
        code = ("import sys; sys.path[:0] = sys.argv[1:]; "
                "from test_archive_watched_rebind import _worker; _worker()")
        return subprocess.run([sys.executable, "-IB", "-c", code, src, str(Path(__file__).resolve().parent)],
                              input=json.dumps([str(self.root), options, mode]),
                              text=True, capture_output=True, timeout=30)

    def test_two_fresh_processes_keep_receipt_and_revocation_stays_effective(self):
        approval = self.seal()
        before = self.store.load()[1]
        lost = self.child(approval, "lost")
        self.assertEqual(lost.returncode, 73, lost.stderr)
        self.assertEqual(lost.stdout, "")
        [receipt] = self.journal.directory.glob("intake-*.json")
        saved = receipt.read_bytes()
        confirmed = self.child(approval, "confirm")
        self.assertEqual(confirmed.returncode, 0, confirmed.stderr)
        self.assertEqual(json.loads(confirmed.stdout), {"reference": json.loads(saved)["receipt"], "new": False})
        after = self.store.load()[1]
        self.assertEqual(len(after["sessions"]), len(before["sessions"]) + 2)
        self.assertEqual({k: v for k, v in after.items() if k != "sessions"},
                         {k: v for k, v in before.items() if k != "sessions"})
        self.rights.change(self.owner, [])
        denied = self.child(approval, "revoked")
        self.assertEqual(denied.returncode, 0, denied.stderr)
        self.assertEqual(json.loads(denied.stdout), {"denied": str(ArchiveUnavailable(None))})
        self.assertEqual(self.store.load()[1]["grants"][self.owner], [])
        self.assertEqual(receipt.read_bytes(), saved)
        self.assertEqual(list(self.journal.directory.glob("intake-*.json")), [receipt])
        self.assertEqual(self.source.read_bytes(), self.raw)

    def test_missing_original_is_not_recreated_from_current_grant(self):
        with self.assertRaises(ArchiveUnavailable):
            self.restore(WatchedBindingOriginal("0" * 64, ()))
        self.assertFalse(self.path.exists())
        self.assertFalse(self.producer._service._watched)

    def test_same_bytes_replacement_of_the_attested_original_is_denied(self):
        approval = self.seal()
        self.restore(approval)
        replacement = self.path.with_suffix(".tmp")
        replacement.touch(mode=0o600)
        replacement.write_bytes(self.path.read_bytes())
        replacement.replace(self.path)
        with self.assertRaises(ArchiveUnavailable):
            self.restore(approval, producer=self.reopen())
        with RequestScope() as scope, self.assertRaises(ArchiveUnavailable):
            self.producer._service.acknowledge_watched(self.token, self.assignment.key, scope,
                                                       journal=self.journal,
                                                       pin_completion=self.producer.pin_completion)

    def test_copied_grants_in_another_authority_store_do_not_restore(self):
        approval = self.seal()
        different = _TestAuthority(self.root / "different.sqlite", initialize=True)
        different.commit(0, self.store.load()[1])
        with self.assertRaises(ArchiveUnavailable):
            self.restore(approval, producer=self.reopen(store=different))

    def test_group_grant_cannot_replace_the_original_direct_grant(self):
        approval = self.seal()
        self.rights.group("synthetic_group", [self.label])
        self.rights.policy(self.owner, groups=["synthetic_group"])
        self.rights.change(self.owner, [])
        with self.assertRaises(ArchiveUnavailable):
            self.restore(approval)
        self.assertEqual(self.store.load()[1]["grants"][self.owner], [])

    def test_restored_binding_rejects_another_actor_with_same_label_and_own_completion(self):
        approval = self.seal()
        self.restore(approval)
        other = uuid4().hex
        self.rights.change(other, [self.label])
        token = self.rights.issue(other)

        other_directory = self.root / "other-completion"
        other_directory.mkdir(mode=0o700)
        (other_directory / "completion.lock").touch(mode=0o600)
        other_area = WatchedCompletionArea.bind(other_directory)
        # A separate trusted producer can make a genuine completion for the
        # other actor under the original, non-restored service.
        independent = WatchedProducer(self.service, self.assignment, other, other_area)
        with RequestScope() as scope:
            self.assertTrue(independent.finish(token, scope, revision=self.assignment.revision,
                                               source_stamp=self.source_stamp))
        other_record = other_directory / "completed.json"
        saved = other_record.read_bytes()
        restored = self.producer._service
        foreign = WatchedProducer(restored, self.assignment, other, other_area)
        with RequestScope() as scope, self.assertRaises(ArchiveUnavailable) as ack_denied:
            restored.acknowledge_watched(token, self.assignment.key, scope, journal=self.journal,
                                         pin_completion=foreign.pin_completion)
        with RequestScope() as scope, self.assertRaises(ArchiveUnavailable) as finish_denied:
            foreign.finish(token, scope, revision=self.assignment.revision, source_stamp=self.source_stamp)
        self.assertEqual(restored.diagnostic(ack_denied.exception.reference).cause, "access")
        self.assertEqual(restored.diagnostic(finish_denied.exception.reference).cause, "access")
        self.assertEqual(list(self.journal.directory.glob("intake-*.json")), [])
        self.assertEqual(other_record.read_bytes(), saved)
        with RequestScope() as scope:
            result = restored.acknowledge_watched(self.token, self.assignment.key, scope, journal=self.journal,
                                                  pin_completion=self.producer.pin_completion)
        self.assertTrue(result["new"])
        self.assertEqual(self.source.read_bytes(), self.raw)

    def test_scope_closed_on_producer_exit_never_exposes_binding_to_competing_ack(self):
        approval = self.seal()
        service = self.producer._service
        original_producer_hold = self.producer._held
        service_lock = service._lock
        producer_released = Event()
        finish_restore = Event()
        attempted_service_lock = Queue()
        restore_scope = None
        contender = None
        second_token = self.rights.issue(self.owner)
        second_producer = WatchedProducer(service, self.assignment, self.owner, self.area)

        @contextmanager
        def delayed_producer_exit():
            with original_producer_hold() as check:
                yield check
            producer_released.set()
            if not finish_restore.wait(timeout=10):
                raise AssertionError("restore exit was not released")
            restore_scope.close()

        class ObservedLock:
            def __enter__(self):
                if get_ident() == contender and attempted_service_lock.empty():
                    obtained = service_lock.acquire(blocking=False)
                    attempted_service_lock.put(obtained)
                    if obtained:
                        return
                service_lock.acquire()

            def __exit__(self, *_):
                service_lock.release()

        def restore():
            nonlocal restore_scope
            with RequestScope() as scope:
                restore_scope = scope
                self.producer.restore_binding(self.token, scope, approval)

        def acknowledge():
            nonlocal contender
            contender = get_ident()
            with RequestScope() as scope:
                return service.acknowledge_watched(second_token, self.assignment.key, scope, journal=self.journal,
                                                   pin_completion=second_producer.pin_completion)

        with (
            patch.object(self.producer, "_held", delayed_producer_exit),
            patch.object(service, "_lock", ObservedLock()),
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            restoring = pool.submit(restore)
            try:
                self.assertTrue(producer_released.wait(timeout=10))
                checking = pool.submit(acknowledge)
                self.assertFalse(attempted_service_lock.get(timeout=10))
                self.assertEqual(list(self.journal.directory.glob("intake-*.json")), [])
            finally:
                finish_restore.set()
            with self.assertRaises(ArchiveUnavailable) as cancelled:
                restoring.result(timeout=10)
            with self.assertRaises(ArchiveUnavailable):
                checking.result(timeout=10)
        self.assertEqual(service.diagnostic(cancelled.exception.reference).cause, "scope")
        self.assertFalse(service._watched)
        self.assertEqual(list(self.journal.directory.glob("intake-*.json")), [])

    def test_authority_exit_failure_does_not_publish_binding(self):
        approval = self.seal()
        pin = self.store.pinned_with_clock

        @contextmanager
        def failing_exit():
            with pin() as held:
                yield held
            raise OSError("synthetic read transaction exit failure")

        with patch.object(self.store, "pinned_with_clock", failing_exit):
            with self.assertRaises(ArchiveUnavailable):
                self.restore(approval)
        self.assertFalse(self.producer._service._watched)
        self.assertEqual(list(self.journal.directory.glob("intake-*.json")), [])

    def test_equal_source_bytes_with_a_different_identity_do_not_restore(self):
        approval = self.seal()
        replacement = self.source.with_suffix(".tmp")
        replacement.touch(mode=0o600)
        replacement.write_bytes(self.raw)
        replacement.replace(self.source)
        with self.assertRaises(ArchiveUnavailable):
            self.restore(approval)


@unittest.skipUnless(
    find_spec("craft_archive") and find_spec("craft_archive.watched"),
    "Optional Archive wheel with watched intake required",
)
class WatchedPreparedSealTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixture = WatchedRebindTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        producer = fixture.producer
        generation, _ = fixture.store.load()
        self.seal_record = {"schema": 1, "purpose": "watched-inspect-binding",
                            "store": [fixture.store._database, fixture.store._identity],
                            "issuer": fixture.issuer, "owner": fixture.owner,
                            "reference": fixture.assignment.key,
                            "source": producer._completion_data(fixture.source_stamp)["binding"],
                            "source_stamp": list(fixture.source_stamp), "label": fixture.label}
        now = int(fixture.store.now())
        self.pre = {"schema": 1, "purpose": "watched-inspect-pre-grant", "seal": self.seal_record,
                    "area": list(fixture.area.identity), "lock": list(fixture.area.lock_stamp),
                    "grant": sha256(b"synthetic approved grant binding").hexdigest(),
                    "issued_at": now - 1, "valid_until": now + 60}
        purpose = "portal-archive-watched-inspect-grant"
        operation = sha256(self.canonical([purpose, fixture.store._identity, [fixture.issuer, fixture.owner],
                                            fixture.label, "add"])).hexdigest()[:32]
        self.receipt = {"schema": 1, "purpose": purpose, "run": operation, "action": "add",
                        "binding": self.pre["grant"], "added": None, "approval": "b" * 64,
                        "result": "added", "generation": generation - 1}
        self.pre_path = fixture.area.directory / "pre-grant.json"
        self.add_path = fixture.area.directory / "inspect-add.json"
        self.pending = fixture.area.directory / "binding.first-seal.pending"
        self.prepared, self.added = self.proofs()

    @staticmethod
    def canonical(value):
        return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"

    @staticmethod
    def write(path, raw):
        from craft_archive import transfer

        with transfer._open(path, "xb") as stream:
            stream.write(raw)
        return sha256(raw).hexdigest(), transfer._single(path)

    def proofs(self):
        self.pre_path.unlink(missing_ok=True)
        self.add_path.unlink(missing_ok=True)
        return (WatchedPreGrantOriginal(*self.write(self.pre_path, self.canonical(self.pre))),
                WatchedInspectAddOriginal(*self.write(self.add_path, self.canonical(self.receipt))))

    def first_seal(self, *, producer=None, token=None, approvals=None):
        fixture = self.fixture
        with RequestScope() as scope:
            return (producer or fixture.producer).seal_prepared_binding(
                token or fixture.token, scope, *(approvals if approvals is not None else (self.prepared, self.added)))

    def assert_unopened(self):
        self.assertFalse(self.fixture.producer._service._watched)
        self.assertFalse(self.fixture.producer._path.exists())

    def test_exact_first_seal_repeats_and_only_existing_restore_opens_it(self):
        fixture = self.fixture
        before = fixture.store.load()
        result = self.first_seal()
        self.assertEqual(self.first_seal(), result)
        self.assertEqual(fixture.path.read_bytes(), json.dumps(self.seal_record).encode("ascii"))
        self.assertEqual(fixture.store.load(), before)
        self.assert_unopened()
        with RequestScope() as scope, self.assertRaises(ArchiveUnavailable):
            fixture.producer.finish(fixture.token, scope, revision=fixture.assignment.revision,
                                    source_stamp=fixture.source_stamp)
        fixture.restore(result)
        with RequestScope() as scope:
            self.assertTrue(fixture.producer.finish(fixture.token, scope, revision=fixture.assignment.revision,
                                                    source_stamp=fixture.source_stamp))
        self.assertEqual(fixture.source.read_bytes(), fixture.raw)

    def test_foreign_owner_and_foreign_store_are_denied_even_with_the_same_right(self):
        fixture = self.fixture
        other = uuid4().hex
        fixture.rights.change(other, [fixture.label])
        token = fixture.rights.issue(other)
        foreign = WatchedProducer(fixture.producer._service, fixture.assignment, other, fixture.area)
        with self.assertRaises(ArchiveUnavailable):
            self.first_seal(producer=foreign, token=token)
        store = _TestAuthority(fixture.root / "different-first-seal.sqlite", initialize=True)
        store.commit(0, fixture.store.load()[1])
        with self.assertRaises(ArchiveUnavailable):
            self.first_seal(producer=fixture.reopen(store=store))
        self.assertFalse(fixture.path.exists())
        self.assert_unopened()

    def test_missing_and_byte_identical_replaced_proofs_are_denied(self):
        for path in (self.pre_path, self.add_path):
            with self.subTest(original=path.name):
                raw = path.read_bytes()
                path.unlink()
                with self.assertRaises(ArchiveUnavailable):
                    self.first_seal()
                self.prepared, self.added = self.proofs()
                replacement = path.with_suffix(".replacement")
                self.write(replacement, raw)
                replacement.replace(path)
                with self.assertRaises(ArchiveUnavailable):
                    self.first_seal()
                self.prepared, self.added = self.proofs()
        self.assertFalse(self.fixture.path.exists())
        self.assert_unopened()

    def test_add_for_a_different_mark_and_expired_scope_are_denied(self):
        fixture = self.fixture
        purpose = self.receipt["purpose"]
        operation = sha256(self.canonical([purpose, fixture.store._identity, [fixture.issuer, fixture.owner],
                                           "archive-" + uuid4().hex, "add"])).hexdigest()[:32]
        actual = self.receipt["run"]
        self.receipt["run"] = operation
        with self.assertRaises(ArchiveUnavailable):
            self.first_seal(approvals=self.proofs())
        self.receipt["run"] = actual
        self.pre["valid_until"] = int(fixture.store.now())
        with self.assertRaises(ArchiveUnavailable):
            self.first_seal(approvals=self.proofs())
        self.assertFalse(fixture.path.exists())
        self.assert_unopened()

    def test_missing_direct_grant_and_denial_override_are_rejected(self):
        fixture = self.fixture
        fixture.rights.group("first_seal_fixture", [fixture.label])
        fixture.rights.policy(fixture.owner, groups=["first_seal_fixture"])
        fixture.rights.change(fixture.owner, [])
        with self.assertRaises(ArchiveUnavailable):
            self.first_seal()
        fixture.rights.change(fixture.owner, [fixture.label])
        fixture.rights.policy(fixture.owner, denied=[fixture.label])
        with self.assertRaises(ArchiveUnavailable):
            self.first_seal()
        self.assertFalse(fixture.path.exists())
        self.assert_unopened()

    def test_same_bytes_with_a_new_source_identity_are_denied(self):
        fixture = self.fixture
        replacement = fixture.source.with_suffix(".replacement")
        self.write(replacement, fixture.raw)
        replacement.replace(fixture.source)
        with self.assertRaises(ArchiveUnavailable):
            self.first_seal()
        self.assertFalse(fixture.path.exists())
        self.assert_unopened()

    def test_completion_area_reopened_with_a_replaced_lock_cannot_reuse_proof(self):
        fixture = self.fixture
        path = fixture.area.directory / "completion.lock"
        replacement = path.with_suffix(".replacement")
        self.write(replacement, path.read_bytes())
        replacement.replace(path)
        rebound = WatchedProducer(fixture.producer._service, fixture.assignment, fixture.owner,
                                  WatchedCompletionArea.bind(fixture.area.directory))
        with self.assertRaises(ArchiveUnavailable):
            self.first_seal(producer=rebound)
        self.assertFalse(fixture.path.exists())
        self.assert_unopened()

    def test_late_add_replacement_after_resolving_authority_cannot_publish(self):
        fixture = self.fixture
        service = fixture.producer._service
        resolve = service._resolve

        def replaced(*args):
            decision = resolve(*args)
            path = self.add_path.with_suffix(".replacement")
            self.write(path, self.add_path.read_bytes())
            path.replace(self.add_path)
            return decision

        with patch.object(service, "_resolve", replaced), self.assertRaises(ArchiveUnavailable):
            self.first_seal()
        self.assertFalse(fixture.path.exists())
        self.assert_unopened()

    def test_closed_request_during_last_file_check_cannot_publish(self):
        fixture = self.fixture
        from craft_archive import transfer

        original = transfer._single
        with RequestScope() as scope:
            def close_after_stage(path):
                value = original(path)
                if path == self.pending:
                    scope.close()
                return value

            with patch.object(transfer, "_single", close_after_stage), self.assertRaises(ArchiveUnavailable):
                fixture.producer.seal_prepared_binding(fixture.token, scope, self.prepared, self.added)
        self.assertFalse(fixture.path.exists())
        self.assert_unopened()

    def test_exact_interrupted_link_can_be_confirmed_without_replacement(self):
        fixture = self.fixture
        link = os.link

        def link_then_fail(source, destination):
            link(source, destination)
            raise OSError("synthetic response lost after link")

        with patch.object(os, "link", link_then_fail), self.assertRaises(ArchiveUnavailable):
            self.first_seal()
        self.assert_unopened()
        self.assertEqual(fixture.path.stat().st_nlink, 2)
        inode = fixture.path.stat().st_ino
        result = self.first_seal()
        self.assertEqual(result.digest, sha256(fixture.path.read_bytes()).hexdigest())
        self.assertEqual(fixture.path.stat().st_ino, inode)
        self.assertFalse(self.pending.exists())
        self.assertEqual(fixture.path.stat().st_nlink, 1)

    def test_conflicting_file_is_never_replaced_in_the_link_window(self):
        fixture = self.fixture
        link = os.link

        def competing_link(source, destination):
            self.write(destination, b"unrelated private file")
            return link(source, destination)

        with patch.object(os, "link", competing_link), self.assertRaises(ArchiveUnavailable):
            self.first_seal()
        with self.assertRaises(ArchiveUnavailable):
            self.first_seal()
        self.assertEqual(fixture.path.read_bytes(), b"unrelated private file")
        self.assert_unopened()

    def test_incomplete_staging_is_preserved_without_a_seal(self):
        partial = b'{"schema":'
        self.write(self.pending, partial)
        with self.assertRaises(ArchiveUnavailable):
            self.first_seal()
        self.assertEqual(self.pending.read_bytes(), partial)
        self.assertFalse(self.fixture.path.exists())
        self.assert_unopened()
