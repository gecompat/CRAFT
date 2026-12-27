"""Verify CRAFT's completion boundary against the existing local Archive components."""

from concurrent.futures import CancelledError
from contextlib import closing, contextmanager, nullcontext
from dataclasses import replace
import importlib.util
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread
import unittest
from unittest.mock import patch
from uuid import uuid4

from craft_app.archive import ArchiveRegistrationError, ArchiveService, ArchiveUnavailable
from craft_app.archive_completion import CompletionApproval, OperationStore
from craft_app.archive_handoff import CatalogApproval, CatalogArea, _area_lock_path
from craft_app.service import Rights, digest
from craft_app.store import Store
from craft_shared.request import RequestScope

if importlib.util.find_spec("craft_archive"):
    from craft_archive import transfer
    from craft_archive.batches import BatchArchive, BatchSource, DocumentApproval
    from craft_archive.catalog import Catalog
    from craft_archive.intake import Assignment
    from craft_archive.scans import Page


def catalog_adapter(catalog, actor, batch, documents, *, operation_id, area_key, binding_digest,
                    confirm_only, before_commit):
    """Stand-in for the proposed API, using real transfer checks and SQLite commit."""
    ((key, job, year, supplier),) = documents
    with batch._confirmed_document(actor, key) as (proof, confirm):
        assert proof.job == job
        with catalog._transaction(write=not confirm_only):
            entry = catalog._fetch(proof.placement.key)
            catalog._admit(actor, ("register",), entry)
            assert (entry.entry.year, entry.entry.supplier) == (year, supplier)
            found = catalog._db.execute("SELECT digest, receipt FROM test_receipts WHERE area=? AND id=?",
                                        (area_key, operation_id)).fetchone()
            if found is None:
                if confirm_only:
                    raise catalog._error("complete_batch", "catalog_conflict")
                receipt = uuid4().hex
                catalog._db.execute("INSERT INTO test_receipts VALUES (?, ?, ?, ?)",
                                    (area_key, operation_id, binding_digest, receipt))
            else:
                assert found[0] == binding_digest
                receipt = found[1]
            confirm()
            before_commit()
            return receipt


@unittest.skipUnless(importlib.util.find_spec("craft_archive"), "Optional local Archive package required")
class CompletionTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name).resolve()
        self.inbox, target, journal, local = (self.home / name for name in ("inbox", "files", "journal", "operations"))
        for folder in (self.inbox, target, journal, local):
            folder.mkdir(mode=0o700)
        self.area = CatalogArea(target, self.home / "catalog.sqlite", journal)
        self.operations = OperationStore(local)
        self.operations.initialize()
        self.source = self.inbox / "batch.fixture"
        self.source.write_bytes(b"Synthetic original")
        revision, stamp = transfer.inspect_source(self.source, authorize=lambda: True)
        self.batch_source = BatchSource("batch", self.source, revision, stamp, 3)
        self.target = target / "letter.fixture"
        self.payload = b"Synthetic reordered output"
        self.operation_id = uuid4().hex
        self.approval_lock = Lock()
        self.reopen()
        approval = self.approval
        batch = BatchArchive(self.service._binding(approval.handle).scan, self.batch_source, journal,
                             current_source=lambda: self.batch_source, load_approval=lambda *_: approval.document,
                             authorize=lambda *_: True)
        with transfer._file_lock(_area_lock_path(self.area, transfer)):
            self.assertEqual(batch.store("operator", approval.document.approval_id).status, "stored")
        with RequestScope() as scope:
            self.service.register_batch_document(self.token, approval.document.approval_id, scope,
                                                 area=self.area, load_approval=lambda *_: approval)
        self.job, = self.rows("SELECT job FROM occurrences")[0]
        self.baseline = self.files()

    def reopen(self, order=(3, 1, 2), *, pending=(), extra_letter=False, excluded=()):
        """Replace all process-local handles, labels and session state."""
        self.rights = Rights(Store())
        self.rights.change("operator", ())
        version, state = self.rights.store.load()
        self.issuer = getattr(self, "issuer", state["issuer"])
        state["issuer"] = self.issuer
        self.rights.store.commit(version, state)
        self.service = ArchiveService(self.rights.store, self.issuer, self.inbox)
        assignment = Assignment("batch", self.source, "fixture-rule", self.batch_source.revision,
                                action="copy", targets=(self.target,))
        handle, grants = self.service.bind(assignment, [Page("batch", n, assignment.revision, n) for n in (1, 2, 3)])
        letters = {"letter": order}
        if extra_letter:
            letters["other"] = (2,)
        revision, _ = self.service.assign(handle, letters, pending=pending, exclude=excluded,
                                          resolved=bool(excluded))
        layout, _, _ = self.service._binding(handle).scan._archive_layout()
        key = uuid4().hex
        doc = DocumentApproval(key, layout, self.batch_source, "letter", self.target, assignment.rule,
                               digest(self.payload), self.payload)
        self.grants = grants["inspect"], grants["copy"], "fixture-register"
        self.rights.change("operator", self.grants)
        self.token = self.rights.issue("operator")
        self.approval = CatalogApproval("operator", handle, revision, doc, order, self.grants, "2025", "supplier")
        self.expiry = self.rights.store.now() + 180

    @contextmanager
    def pin(self, actor, operation):
        with self.approval_lock:
            self.assertEqual((actor, operation), ("operator", self.operation_id))

            def lookup(key):
                if self.approval is not None and key == self.approval.document.approval_id:
                    return CompletionApproval(self.approval, self.job, self.expiry)

            yield lookup

    def complete(self, *, confirm_only=False, token=None, key=None, job=None, adapter=catalog_adapter, scope=None):
        key = key or self.approval.document.approval_id
        if adapter is not None:
            with closing(sqlite3.connect(self.area.database)) as db, db:
                db.execute("CREATE TABLE IF NOT EXISTS test_receipts "
                           "(area TEXT, id TEXT, digest TEXT, receipt TEXT, PRIMARY KEY(area,id))")
        stub = nullcontext() if adapter is None else patch.object(Catalog, "complete_batch", adapter, create=True)
        with ((scope or RequestScope()) as request, stub,
              patch.object(BatchArchive, "store", side_effect=AssertionError("Transfer replay")),
              patch.object(BatchArchive, "close", side_effect=AssertionError("Source closure"))):
            return self.service.complete_batch(token or self.token, self.operation_id,
                                               ((key, job or self.job, "2025", "supplier"),), request,
                                               area=self.area, operations=self.operations,
                                               pin_approvals=self.pin, confirm_only=confirm_only)

    def files(self):
        return (self.source.read_bytes(), self.target.read_bytes(),
                {p.name: p.read_bytes() for p in self.area.journal.glob("*.json")})

    def rows(self, query="SELECT receipt FROM test_receipts"):
        with closing(sqlite3.connect(self.area.database)) as db:
            if query == "SELECT receipt FROM test_receipts" and not db.execute(
                "SELECT 1 FROM sqlite_master WHERE name='test_receipts'"
            ).fetchone():
                return []
            return db.execute(query).fetchall()

    def tearDown(self):
        if hasattr(self, "baseline"):
            self.assertEqual(self.files(), self.baseline)

    def test_restart_confirms_same_receipt_with_new_session_and_approval(self):
        receipt = self.complete()
        self.assertEqual(self.complete(), receipt)
        old_token, old_approval = self.token, self.approval
        self.reopen()
        self.operations = OperationStore(self.home / "operations")
        self.assertNotEqual(self.approval.handle, old_approval.handle)
        self.assertNotEqual(self.approval.document.layout, old_approval.document.layout)
        self.assertNotEqual(self.grants, old_approval.grants)
        self.assertNotEqual(self.approval.document.approval_id, old_approval.document.approval_id)
        with self.assertRaises(ArchiveUnavailable):
            self.complete(confirm_only=True, token=old_token)
        with self.assertRaises(ArchiveUnavailable):
            self.complete(confirm_only=True, key=old_approval.document.approval_id)
        self.assertEqual(self.complete(confirm_only=True), receipt)
        self.assertEqual(self.rows(), [(receipt,)])
        with closing(sqlite3.connect(self.home / "operations/archive-operations.sqlite")) as db:
            [(key, signature)] = db.execute("SELECT * FROM operations").fetchall()
        self.assertEqual(key, self.operation_id)
        self.assertRegex(signature, r"^[0-9a-f]{64}$")

    def test_missing_and_changed_bindings_and_missing_receipt_do_not_create(self):
        with self.assertRaises(ArchiveUnavailable) as missing:
            self.complete(confirm_only=True)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.service.diagnostic(missing.exception.reference).cause, "operation_binding")
        receipt = self.complete()
        self.reopen((2, 1, 3))
        with self.assertRaises(ArchiveUnavailable) as changed:
            self.complete(confirm_only=True)
        self.assertEqual(str(changed.exception), str(missing.exception))
        self.reopen()
        with self.assertRaises(ArchiveUnavailable):
            self.complete(confirm_only=True, job=uuid4().hex * 2)
        approved = self.approval
        self.approval = replace(approved, document=replace(approved.document, target=self.target.with_suffix(".other")))
        with self.assertRaises(ArchiveUnavailable):
            self.complete(confirm_only=True)
        self.approval = approved
        self.assertEqual(self.rows(), [(receipt,)])
        with closing(sqlite3.connect(self.area.database)) as db, db:
            db.execute("DELETE FROM test_receipts")
        with self.assertRaises(ArchiveRegistrationError):
            self.complete(confirm_only=True)
        self.assertEqual(self.rows(), [])

    def test_incomplete_approval_set_leaves_same_operation_available(self):
        for variant in ({"pending": (2,)}, {"excluded": (2,)}, {"extra_letter": True}):
            with self.subTest(variant=variant):
                self.reopen((3, 1), **variant)
                with self.assertRaises(ArchiveUnavailable):
                    self.complete()
                with closing(sqlite3.connect(self.home / "operations/archive-operations.sqlite")) as db:
                    self.assertEqual(db.execute("SELECT id FROM operations").fetchall(), [])
        self.reopen()
        receipt = self.complete()
        self.assertEqual(self.rows(), [(receipt,)])

    def test_revocation_and_expiry_at_final_check_roll_back(self):
        def late_change(change):
            def adapter(catalog, *args, before_commit, **kwargs):
                def verify():
                    change()
                    before_commit()
                return catalog_adapter(catalog, *args, before_commit=verify, **kwargs)
            return adapter

        with self.assertRaises(ArchiveUnavailable):
            self.complete(adapter=late_change(lambda: self.rights.change("operator", self.grants[:2])))
        self.assertEqual(self.rows(), [])
        self.rights.change("operator", self.grants)
        with self.assertRaises(ArchiveUnavailable) as expired:
            self.complete(adapter=late_change(lambda: setattr(self, "expiry", self.rights.store.now() + 1)))
        self.assertEqual(self.service.diagnostic(expired.exception.reference).cause, "approval_expiry")
        self.assertEqual(self.rows(), [])
        clock = self.rights.store.now()
        self.expiry = clock + 1800
        with patch.object(self.rights.store, "now", side_effect=lambda: clock):
            def approach_expiry():
                nonlocal clock
                clock += 897
            with self.assertRaises(ArchiveUnavailable) as session_expired:
                self.complete(adapter=late_change(approach_expiry))
        self.assertEqual(self.service.diagnostic(session_expired.exception.reference).cause, "session")
        self.assertEqual(self.rows(), [])

    def test_authority_approval_and_area_remain_pinned_through_return(self):
        started, changed = Event(), Event()

        def revoke():
            started.set()
            self.rights.change("operator", self.grants[:2])
            changed.set()

        worker = Thread(target=revoke, daemon=True)

        def adapter(catalog, *args, before_commit, **kwargs):
            def verify():
                before_commit()
                worker.start()
                self.assertTrue(started.wait(2))
                self.assertTrue(self.rights.store._lock.locked())
            receipt = catalog_adapter(catalog, *args, before_commit=verify, **kwargs)
            self.assertFalse(changed.is_set())
            self.assertTrue(self.approval_lock.locked())
            with self.assertRaises(OSError), transfer._file_lock(_area_lock_path(self.area, transfer)):
                self.fail("Concurrent area access must be refused.")
            return receipt

        try:
            self.assertEqual(self.rows(), [])
            receipt = self.complete(adapter=adapter)
        finally:
            if worker.ident is not None:
                worker.join(5)
        self.assertTrue(changed.is_set())
        self.assertEqual(self.rows(), [(receipt,)])
        with self.assertRaises(ArchiveUnavailable):
            self.complete(confirm_only=True)

    def test_cancellation_and_diagnostic_failure_leave_no_receipt(self):
        scope = RequestScope()

        def adapter(catalog, *args, before_commit, **kwargs):
            def verify():
                scope.cancel()
                before_commit()
            return catalog_adapter(catalog, *args, before_commit=verify, **kwargs)

        with self.assertRaises(CancelledError):
            self.complete(scope=scope, adapter=adapter)
        self.assertEqual(self.rows(), [])

        class NoDiagnostics:
            def append(self, event):
                raise OSError("private diagnostic detail")

        with patch.object(self.service, "_diagnostics", NoDiagnostics()):
            with self.assertRaises(ArchiveUnavailable) as failure:
                self.complete(key=uuid4().hex)
        self.assertIsNone(failure.exception.reference)
        self.assertNotIn("private", str(failure.exception))
        self.assertEqual(self.rows(), [])

    @unittest.skipUnless(importlib.util.find_spec("craft_archive") and hasattr(Catalog, "complete_batch"),
                         "Requires the optional Archive batch completion API")
    def test_actual_archive_catalog_is_opt_in_and_confirms_receipt(self):
        with self.assertRaises(ArchiveRegistrationError) as disabled:
            self.complete(adapter=None)
        self.assertEqual(self.service.diagnostic(disabled.exception.reference).cause, "completion_not_enabled")
        with Catalog(self.area.database, self.area.root, authorize=lambda *_: True) as catalog:
            catalog.enable_batch_completion()
        with self.assertRaises(ArchiveUnavailable) as missing:
            self.complete(adapter=None, confirm_only=True)
        self.assertEqual(self.service.diagnostic(missing.exception.reference).cause, "receipt_unconfirmed")
        self.assertEqual(self.rows("SELECT receipt FROM batch_completions"), [])

        commit_check = Catalog._completion_commit_check

        def revoke(catalog, actor, items, checks, before_commit):
            def revoked():
                self.rights.change("operator", self.grants[:2])
                before_commit()
            return commit_check(catalog, actor, items, checks, revoked)

        with patch.object(Catalog, "_completion_commit_check", revoke), self.assertRaises(ArchiveUnavailable):
            self.complete(adapter=None)
        self.assertEqual(self.rows("SELECT receipt FROM batch_completions"), [])
        self.rights.change("operator", self.grants)
        receipt = self.complete(adapter=None)
        self.reopen()
        self.operations = OperationStore(self.home / "operations")
        self.assertEqual(self.complete(adapter=None, confirm_only=True), receipt)
        self.assertEqual(self.rows("SELECT receipt FROM batch_completions"), [(receipt,)])
