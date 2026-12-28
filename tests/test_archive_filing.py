"""Synthetic local PDF filing through the optional installed Archive package."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import asdict, replace
from importlib.util import find_spec
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
from unittest import skipUnless, TestCase
from unittest.mock import patch
from uuid import uuid4

from reportlab.pdfgen.canvas import Canvas

from craft_app.archive import ArchiveRegistrationError, ArchiveService, ArchiveUnavailable
from craft_app.archive_completion import OperationStore
from craft_app.archive_filing import FilingAssignment, SingleFileFiling
from craft_app.service import Rights, digest
from craft_app.store import Store
from craft_shared.request import RequestScope


@contextmanager
def _hold(assignment, root):
    from craft_archive.transfer import _file_lock

    with _file_lock(root / "assignment.lock", create=False):
        yield assignment


def _resume_fixture():
    """Use a new interpreter and the same durable synthetic operation binding."""
    request = json.load(sys.stdin)
    root = Path(request["root"])
    store = Store()
    store.commit(0, request["authority"])
    binding = request["binding"]
    for key in ("source", "destination"):
        binding[key] = Path(binding[key])
    item = FilingAssignment(**binding)
    service = ArchiveService(store, request["authority"]["issuer"], item.source.parent)
    filing = SingleFileFiling(service, item, root / "journal", OperationStore(root / "operations"),
                              pin_assignment=lambda reference: _hold(item, root))
    with RequestScope() as scope:
        result = filing.resume(request["token"], request["operation"], request["filename"], scope)
    print(json.dumps(asdict(result)))


def _requires_placement_reader(method):
    if find_spec("craft_archive") is None:
        return method
    from craft_archive.intake import Intake

    return skipUnless(hasattr(Intake, "confirmed_archive"), "Archive placement reader required")(method)


@skipUnless(find_spec("craft_archive"), "Optional local Archive package required")
class SingleFileFilingTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="archive-single-file-"))).resolve()
        for directory in ("inbox", "out", "journal", "operations"):
            (self.root / directory).mkdir(mode=0o700)
        (self.root / "assignment.lock").touch(mode=0o600)
        self.path = self.root / "inbox" / "unfiled.pdf"
        pdf = Canvas(str(self.path), invariant=True)
        pdf.drawString(30, 30, "Synthetic archive fixture")
        pdf.save()
        self.original = self.path.read_bytes()
        self.old_identity = self.path.stat().st_ino
        self.owner = uuid4().hex
        self.rights = Rights(Store())
        self.rights.change(self.owner, [])
        self.issuer = self.rights.store.load()[1]["issuer"]
        self.item = FilingAssignment(uuid4().hex, self.owner, self.path, digest(self.original),
                                     self.root / "out", "rule-version-1", "Vorschlag.pdf")
        self.current = self.item
        self.read, self.write = self.item.grants(self.issuer)
        self.rights.change(self.owner, [self.read])
        self.token = self.rights.issue(self.owner)
        self.service = ArchiveService(self.rights.store, self.issuer, self.path.parent)
        self.operations = OperationStore(self.root / "operations")
        self.operations.initialize()
        self.hold_active = False
        self.filing = SingleFileFiling(self.service, self.item, self.root / "journal", self.operations,
                                       pin_assignment=self._pin)

    @contextmanager
    def _pin(self, reference):
        self.assertEqual(reference, self.item.reference)
        self.assertFalse(self.hold_active)
        self.hold_active = True
        try:
            with _hold(self.current, self.root) as current:
                yield current
        finally:
            self.hold_active = False

    def preview(self, filename=None, *, token=None):
        with RequestScope() as scope:
            return self.filing.preview(token or self.token, scope, filename=filename)

    def confirm(self, review):
        with RequestScope() as scope:
            return self.filing.confirm(self.token, review.operation, scope)

    def resume(self, review, *, filename=None):
        with RequestScope() as scope:
            return self.filing.resume(self.token, review.operation, filename or review.filename, scope)

    def operations_count(self):
        with closing(sqlite3.connect(self.root / "operations" / "archive-operations.sqlite")) as db:
            return db.execute("SELECT count(*) FROM operations").fetchone()[0]

    def observed_files(self):
        return {path: (path.stat().st_ino, path.stat().st_mtime_ns, path.read_bytes())
                for path in self.root.rglob("*") if path.is_file()}

    @_requires_placement_reader
    def test_confirmed_placement_holds_exact_transfer_and_performs_no_writes(self):
        from craft_archive import transfer
        from craft_archive.intake import Intake

        self.rights.change(self.owner, [self.read, self.write])
        review = self.preview()
        self.confirm(review)
        target = self.item.destination / review.filename
        journal = self.root / "journal"
        plan = transfer.plan_copy(self.path, target, journal, authorize=lambda: True)
        before = self.observed_files()
        authority = self.rights.store.load()
        with patch.object(Intake, "resume_archive", side_effect=AssertionError), RequestScope() as scope:
            with self.filing.confirmed_placement(self.token, review.operation, review.filename, scope) as (result, recheck):
                self.assertEqual((result.status, result.reason, result.operation_id),
                                 ("retained", "requested_retention", plan.operation_id))
                self.assertEqual((result.placement.path, result.placement.revision, result.placement.stamp),
                                 (target, self.item.revision, transfer._single(target)))
                self.assertEqual((result.placement.key, result.placement.rule), (self.item.reference, self.item.rule))
                self.assertTrue(self.hold_active)
                self.assertTrue(self.rights.store._lock.locked())
                lock = transfer._journal(plan).with_suffix(".lock")
                with self.assertRaises(transfer.CopyError), transfer._file_lock(lock, create=False):
                    self.fail("A competing transfer worker obtained the lock")
                self.assertTrue(recheck())
            with self.assertRaises(ArchiveUnavailable):
                recheck()
        self.assertEqual(self.observed_files(), before)
        self.assertEqual(self.rights.store.load(), authority)

    @_requires_placement_reader
    def test_unconfirmed_or_stale_placement_leaves_original_state_unchanged(self):
        from craft_archive import transfer

        self.rights.change(self.owner, [self.read, self.write])
        review = self.preview()

        def absent(operation, filename, token=self.token):
            before = self.observed_files()
            with RequestScope() as scope, self.assertRaises(ArchiveUnavailable):
                with self.filing.confirmed_placement(token, operation, filename, scope):
                    self.fail("An incomplete or unrelated operation was accepted")
            self.assertEqual(self.observed_files(), before)

        absent(review.operation, review.filename)
        self.assertEqual(self.operations_count(), 0)
        with patch.object(transfer, "_publish", side_effect=OSError("synthetic interruption")):
            with self.assertRaises(ArchiveRegistrationError):
                self.confirm(review)
        absent(review.operation, review.filename)
        self.assertFalse((self.item.destination / review.filename).exists())
        self.assertEqual(self.operations_count(), 1)

        self.resume(review)
        absent(uuid4().hex, review.filename)
        absent(review.operation, "other.pdf")
        other = uuid4().hex
        self.rights.change(other, [self.read, self.write])
        absent(review.operation, review.filename, self.rights.issue(other))
        self.current = replace(self.item, rule="rule-version-2")
        absent(review.operation, review.filename)

    @_requires_placement_reader
    def test_placement_recheck_rejects_a_byte_identical_replacement(self):
        self.rights.change(self.owner, [self.read, self.write])
        review = self.preview()
        self.confirm(review)
        target = self.item.destination / review.filename
        replacement = self.root / "replacement.pdf"
        replacement.write_bytes(self.original)
        original_target = self.root / "retained-test-target.pdf"
        with RequestScope() as scope:
            with self.filing.confirmed_placement(self.token, review.operation, review.filename, scope) as (_, recheck):
                target.rename(original_target)
                replacement.rename(target)
                self.assertNotEqual(target.stat().st_ino, original_target.stat().st_ino)
                with self.assertRaises(ArchiveUnavailable):
                    recheck()

        before = self.observed_files()
        with RequestScope() as scope, self.assertRaises(ArchiveUnavailable):
            with self.filing.confirmed_placement(self.token, review.operation, review.filename, scope):
                self.fail("A byte-identical replacement was accepted")
        self.assertEqual(self.observed_files(), before)
        self.assertEqual(self.path.stat().st_ino, self.old_identity)
        self.assertEqual(self.path.read_bytes(), self.original)

    @_requires_placement_reader
    def test_placement_pin_serializes_revocation_and_next_request_denies(self):
        self.rights.change(self.owner, [self.read, self.write])
        now = self.rights.store.now()
        self.rights.policy(self.owner, valid_until=now + 10)
        review = self.preview()
        self.confirm(review)
        started = Event()

        def revoke():
            started.set()
            self.rights.change(self.owner, [self.read])

        with ThreadPoolExecutor(max_workers=1) as executor:
            with patch.object(self.rights.store, "now", lambda: now), RequestScope() as scope:
                with self.filing.confirmed_placement(self.token, review.operation, review.filename, scope) as (_, recheck):
                    future = executor.submit(revoke)
                    self.assertTrue(started.wait(5))
                    self.assertFalse(future.done())
                    self.assertTrue(recheck())
                    now += 11
                    with self.assertRaises(ArchiveUnavailable):
                        recheck()
            future.result(timeout=5)

        self.rights.policy(self.owner)
        before = self.observed_files()
        with RequestScope() as scope, self.assertRaises(ArchiveUnavailable):
            with self.filing.confirmed_placement(self.token, review.operation, review.filename, scope):
                self.fail("The revoked write grant was accepted")
        self.assertEqual(self.observed_files(), before)

    def test_explicit_approval_name_change_and_retry_after_lost_reply_in_new_process(self):
        from craft_archive.intake import Intake
        from craft_archive.transfer import CopyError, _file_lock

        proposed = self.preview()
        self.assertEqual(proposed.filename, "Vorschlag.pdf")
        edited = self.preview("Ablage März.pdf")
        self.assertFalse(list(self.item.destination.iterdir()))
        with self.assertRaises(ArchiveUnavailable):
            self.confirm(edited)
        self.assertEqual(self.operations_count(), 0)
        self.rights.change(self.owner, [self.read, self.write])
        with self.assertRaises(ArchiveUnavailable):
            self.confirm(proposed)
        with self.assertRaises(ArchiveUnavailable):
            self.resume(edited)  # A preview alone cannot authorize recovery.

        original_resume = Intake.resume_archive

        def lose_reply(intake, actor, operation):
            self.assertTrue(self.hold_active)
            self.assertTrue(self.rights.store._lock.locked())
            with self.assertRaises(CopyError), _file_lock(self.root / "assignment.lock", create=False):
                self.fail("A competing assignment writer obtained the lock")
            self.assertEqual(original_resume(intake, actor, operation).status, "retained")
            raise OSError("synthetic response failure")

        with patch.object(Intake, "resume_archive", lose_reply):
            with self.assertRaisesRegex(ArchiveRegistrationError, "Resume the same operation"):
                self.confirm(edited)

        target = self.item.destination / edited.filename
        before = target.stat().st_ino
        request = {"root": str(self.root), "authority": self.rights.store.load()[1],
                   "binding": {**asdict(self.item), "source": str(self.item.source),
                               "destination": str(self.item.destination)},
                   "token": self.token, "operation": edited.operation, "filename": edited.filename}
        recovered = subprocess.run([sys.executable, "-B", "-c", "import test_archive_filing as t; t._resume_fixture()"],
                                   cwd=Path(__file__).parent, input=json.dumps(request), text=True,
                                   capture_output=True, check=True, timeout=30)
        self.assertEqual(json.loads(recovered.stdout), {"operation": edited.operation, "filename": edited.filename,
                                                       "source_retained": True, "reason": "requested_retention"})
        self.assertEqual(asdict(self.resume(edited)), json.loads(recovered.stdout))
        self.assertEqual(self.operations_count(), 1)
        self.assertEqual(list(self.item.destination.iterdir()), [target])
        self.assertEqual((self.path.stat().st_ino, target.stat().st_ino), (self.old_identity, before))
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertEqual(target.read_bytes(), self.original)
        with self.assertRaises(ArchiveUnavailable):
            self.resume(edited, filename="other.pdf")
        self.rights.change(self.owner, [self.read])
        with self.assertRaises(ArchiveUnavailable):
            self.resume(edited)

    def test_equal_byte_foreign_target_blocks_confirmation_without_overwrite(self):
        self.rights.change(self.owner, [self.read, self.write])
        review = self.preview()
        occupied = self.item.destination / review.filename.swapcase()
        occupied.write_bytes(self.original)
        identity = occupied.stat().st_ino
        with self.assertRaisesRegex(ArchiveRegistrationError, "already in use") as error:
            self.confirm(review)
        self.assertIsNotNone(self.service.diagnostic(error.exception.reference))
        self.assertNotIn(str(self.root), str(error.exception))
        with self.assertRaisesRegex(ArchiveRegistrationError, "already in use"):
            self.preview()
        self.assertEqual(occupied.stat().st_ino, identity)
        self.assertEqual(occupied.read_bytes(), self.original)
        self.assertEqual(self.operations_count(), 0)
        self.assertFalse(list((self.root / "journal").iterdir()))

    def test_interrupted_transfer_belongs_to_its_original_confirmation(self):
        from craft_archive import transfer

        self.rights.change(self.owner, [self.read, self.write])
        first = self.preview()
        with patch.object(transfer, "_publish", side_effect=OSError("synthetic publication interruption")):
            with self.assertRaisesRegex(ArchiveRegistrationError, "Resume the same operation"):
                self.confirm(first)
        self.assertEqual(self.operations_count(), 1)
        destination = self.item.destination / first.filename
        self.assertFalse(destination.exists())
        staged, = self.item.destination.iterdir()
        journal = self.root / "journal"
        before = {path: (path.stat().st_ino, path.read_bytes()) for path in [*journal.iterdir(), staged]}

        competing = self.preview(first.filename)
        self.assertNotEqual(first.operation, competing.operation)
        with self.assertRaises(ArchiveUnavailable) as conflict:
            self.confirm(competing)
        self.assertEqual(self.service.diagnostic(conflict.exception.reference).cause, "operation_binding")
        self.assertEqual(self.operations_count(), 1)
        self.assertEqual(set(journal.iterdir()) | set(self.item.destination.iterdir()), set(before))
        self.assertEqual({path: (path.stat().st_ino, path.read_bytes()) for path in before}, before)
        with self.assertRaises(ArchiveUnavailable):
            self.resume(competing)

        recovered = self.resume(first)
        self.assertEqual(recovered.operation, first.operation)
        self.assertTrue(recovered.source_retained)
        self.assertEqual(self.operations_count(), 1)
        self.assertEqual(list(self.item.destination.iterdir()), [destination])
        self.assertEqual(destination.read_bytes(), self.original)
        self.assertEqual(self.path.stat().st_ino, self.old_identity)
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_neutral_owner_and_revision_and_portable_filename(self):
        self.rights.change(self.owner, [self.read, self.write])
        other = uuid4().hex
        self.rights.change(other, [self.read, self.write])
        with self.assertRaises(ArchiveUnavailable) as foreign:
            self.preview(token=self.rights.issue(other))
        self.current = None
        with self.assertRaises(ArchiveUnavailable) as missing:
            self.preview()
        self.assertEqual(str(foreign.exception), str(missing.exception))
        self.current = self.item
        for name in ("../escape.pdf", "A\\escape.pdf", "C:escape.pdf", "CON.pdf", "lpt1.PDF", "a .pdf", "a.txt"):
            with self.subTest(name=name), self.assertRaisesRegex(ArchiveRegistrationError, "valid PDF filename"):
                self.preview(name)
        review = self.preview()
        self.current = replace(self.item, rule="rule-version-2")
        with self.assertRaises(ArchiveUnavailable):
            self.confirm(review)
        self.current = self.item
        replacement = self.path.with_name("replacement.pdf")
        replacement.write_bytes(self.original)
        replacement.replace(self.path)
        self.assertNotEqual(self.path.stat().st_ino, self.old_identity)
        with self.assertRaises(ArchiveUnavailable):
            self.confirm(review)
        self.assertEqual(self.operations_count(), 0)
        self.assertFalse(list(self.item.destination.iterdir()))

    def test_pinned_clock_expiry_before_physical_publication(self):
        from craft_archive import transfer

        now = self.rights.store.now()
        self.rights.change(self.owner, [self.read, self.write])
        self.rights.policy(self.owner, valid_until=now + 10)
        review = self.preview()
        publish = transfer._publish

        def expire(*args):
            nonlocal now
            self.assertTrue(self.hold_active)
            self.assertTrue(self.rights.store._lock.locked())
            now += 11
            return publish(*args)

        with patch.object(self.rights.store, "now", lambda: now), patch.object(transfer, "_publish", expire):
            with self.assertRaises(ArchiveUnavailable):
                self.confirm(review)
            self.assertFalse((self.item.destination / review.filename).exists())
            with self.assertRaises(ArchiveUnavailable):
                self.resume(review)
        self.assertEqual(self.path.read_bytes(), self.original)
        self.rights.policy(self.owner)
        staged, = self.item.destination.iterdir()
        self.assertEqual(staged.suffix, ".part")
        staged_identity = staged.stat().st_ino
        blocker = self.item.destination / review.filename.swapcase()
        blocker.write_bytes(self.original)
        identity = blocker.stat().st_ino
        with self.assertRaisesRegex(ArchiveRegistrationError, "already in use"):
            self.resume(review)
        self.assertEqual(set(self.item.destination.iterdir()), {blocker, staged})
        self.assertEqual(staged.stat().st_ino, staged_identity)
        self.assertEqual(staged.read_bytes(), self.original)
        self.assertEqual(blocker.stat().st_ino, identity)
        self.assertEqual(blocker.read_bytes(), self.original)
        blocker.unlink()
        self.assertTrue(self.resume(review).source_retained)
        completed, = self.item.destination.iterdir()
        self.assertEqual(completed.name, review.filename)
        self.assertEqual(completed.read_bytes(), self.original)
        self.assertEqual(self.operations_count(), 1)
