"""Synthetic local PDF filing through the optional installed Archive package."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import asdict, replace
from importlib.util import find_spec
import json
import os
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


def _requires_catalog_registration(method):
    if find_spec("craft_archive") is None:
        return method
    from craft_archive.catalog import Catalog

    return skipUnless(hasattr(Catalog, "register_confirmed_archive"), "Archive catalog registration required")(method)


@skipUnless(find_spec("craft_archive"), "Optional local Archive package required")
class SingleFileFilingTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="archive-single-file-"))).resolve() / "private"
        if os.name == "nt":
            from test_local_install_starter import create_windows_fixture

            create_windows_fixture(self.root)
        else:
            self.root.mkdir(mode=0o700)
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

    def catalog_fixture(self):
        from craft_app.archive_filing_catalog import FilingCatalogApproval
        from craft_archive.catalog import Provenance

        binding = self.catalog_binding()
        self.rights.change(self.owner, [self.read, self.write])
        review = self.preview()
        self.confirm(review)
        # The fixture producer supplies the independently known source ID,
        # one-page revision and classification, outside any catalog call.
        approval = FilingCatalogApproval(self.item, review.operation, review.filename,
                                         Provenance("fixture-source", self.item.revision, (1,)), "2025", "synthetic")
        return binding, approval

    def catalog_binding(self):
        from craft_app.archive_handoff import CatalogArea, _area_lock_path
        from craft_app.archive_inventory import CatalogPreviewBinding
        from craft_archive import transfer
        from craft_archive.catalog import Catalog

        folder = self.root / "catalog"
        folder.mkdir(mode=0o700)
        area = CatalogArea(self.item.destination, folder / "catalog.sqlite", self.root / "journal")
        with Catalog(area.database, area.root, authorize=lambda *_: False):
            pass
        _area_lock_path(area, transfer).touch(mode=0o600)
        return CatalogPreviewBinding.bind(area, self.issuer, self.owner)

    def register_placement(self, binding, approval, *, token=None, confirm_only=False, check_approval=None):
        if check_approval is None:
            check_approval = lambda value: value == approval
        with RequestScope() as scope:
            return self.filing.register_placement(token or self.token, scope, binding=binding, approval=approval,
                                                  check_approval=check_approval, confirm_only=confirm_only)

    def catalog_rows(self, binding):
        from craft_archive.catalog import _decode

        with closing(sqlite3.connect(binding.area.database.as_uri() + "?mode=ro", uri=True)) as db:
            return [_decode(raw) for (raw,) in db.execute("SELECT metadata FROM occurrences ORDER BY key")]

    def scoped_catalog(self, binding):
        from craft_app.archive_filing_catalog import FilingCatalogPolicy, FilingRuleBinding

        rule = FilingRuleBinding.bind(uuid4().hex, digest(b"synthetic assignment profile"), 1,
                                      self.path.parent, self.item.destination, extension=".pdf")
        now = self.rights.store.now()
        return FilingCatalogPolicy(digest(b"independently approved synthetic rule"), binding, None,
                                   rule, "2025", "synthetic", now - 1, now + 30)

    def scoped_source(self, binding, name, policy):
        from craft_app.archive_filing_catalog import FilingCatalogApproval
        from craft_archive.catalog import Provenance

        path = self.path.with_name(name + ".pdf")
        pdf = Canvas(str(path), invariant=True)
        pdf.drawString(30, 30, name)
        pdf.save()
        assignment = replace(self.item, reference=uuid4().hex, source=path, revision=digest(path.read_bytes()),
                             rule="producer-" + name, suggested_filename=name + ".pdf")
        filing = SingleFileFiling(self.service, assignment, binding.area.journal, self.operations,
                                  pin_assignment=lambda _: _hold(assignment, self.root))
        current = self.rights.store.load()[1]["grants"][self.owner]
        self.rights.change(self.owner, [*current, *assignment.grants(self.issuer)])
        with RequestScope() as scope:
            review = filing.preview(self.token, scope)
        with RequestScope() as scope:
            filing.confirm(self.token, review.operation, scope)
        approval = FilingCatalogApproval(assignment, review.operation, review.filename,
                    Provenance(name, assignment.revision, (1,)), policy.year, policy.supplier)
        return filing, approval

    def scoped_registration(self, filing, policy, approval, *, check_policy=None, verify_approval=None,
                            confirm_only=False, token=None):
        with RequestScope() as scope, patch.object(self.rights.store, "load", side_effect=AssertionError("Authority reentry")):
            return filing.register_scoped_placement(token or self.token, scope, policy=policy, approval=approval,
                check_policy=check_policy or (lambda value: value == policy),
                verify_approval=verify_approval or (lambda value: policy.rule if value == approval else None),
                confirm_only=confirm_only)

    def scoped_filing(self, policy, name, *, pages=1):
        from craft_app.archive_filing_catalog import ScopedFilingProof
        from craft_archive import transfer

        source = self.path.with_name(name + ".pdf")
        pdf = Canvas(str(source), invariant=True)
        for page in range(1, pages + 1):
            pdf.drawString(30, 30, f"Synthetic filing fixture {name}, page {page}")
            pdf.showPage()
        pdf.save()
        revision, stamp = transfer.inspect_source(source, authorize=lambda: True)
        item = replace(self.item, reference=uuid4().hex, source=source, revision=revision,
                       rule="file-proof-" + name, suggested_filename=name + "-filed.pdf")
        original = ScopedFilingProof(policy.approval_sha256, item, policy.rule, stamp,
                                     digest(json.dumps([item.binding(), pages]).encode()))
        live = {"proof": original, "policy": policy, "held": False}

        @contextmanager
        def pin(reference):
            self.assertEqual(reference, item.reference)
            self.assertFalse(live["held"])
            with _hold(item, self.root):
                live["held"] = True
                try:
                    yield item
                finally:
                    live["held"] = False

        def check_policy(candidate):
            self.assertTrue(live["held"])
            self.assertTrue(self.rights.store._lock.locked())
            return live["policy"] == candidate

        def read_proof(candidate):
            self.assertTrue(live["held"])
            self.assertTrue(self.rights.store._lock.locked())
            self.assertEqual(candidate, item)
            return live["proof"]

        filing = SingleFileFiling(self.service, item, policy.binding.area.journal, self.operations,
                                  pin_assignment=pin, policy=policy, check_policy=check_policy, read_proof=read_proof)
        return filing, item, live

    @_requires_catalog_registration
    def test_scoped_filing_uses_separate_direct_rights_for_distinct_pdfs(self):
        from craft_app.archive_filing_catalog import FilingCatalogApproval, ScopedFilingReceipt
        from craft_archive import transfer
        from craft_archive.catalog import Provenance

        binding = self.catalog_binding()
        policy = self.scoped_catalog(binding)
        read, write = policy.filing_grants()
        self.assertNotEqual(read, write)
        first, a, _ = self.scoped_filing(policy, "scoped-a")
        second, b, _ = self.scoped_filing(policy, "scoped-b", pages=2)
        self.assertNotEqual(a.revision, b.revision)
        self.assertNotEqual(a.source.stat().st_ino, b.source.stat().st_ino)
        source_inventory = {item.source: self.observed_files()[item.source] for item in (a, b)}
        occupied = b.destination / "occupied.pdf"
        occupied.write_bytes(b.source.read_bytes())
        occupied_stamp = self.observed_files()[occupied]

        self.rights.change(self.owner, list(a.grants(self.issuer)))
        with RequestScope() as scope, patch.object(first, "_read_proof") as read_proof:
            with self.assertRaises(ArchiveUnavailable):
                first.preview(self.token, scope)
            read_proof.assert_not_called()
        self.rights.group("filing-write-group", [write])
        self.rights.policy(self.owner, groups=("filing-write-group",))
        self.rights.change(self.owner, [read])
        with RequestScope() as scope:
            review = first.preview(self.token, scope)
            with self.assertRaises(ArchiveUnavailable):
                first.confirm(self.token, review.operation, scope)
        self.assertEqual(self.operations_count(), 0)

        self.rights.change(self.owner, [read, write, policy.register_grant(), policy.receipt_grant()])
        with RequestScope() as scope, patch.object(self.rights.store, "load", side_effect=AssertionError("Authority reentry")):
            with self.assertRaises(ArchiveRegistrationError):
                second.preview(self.token, scope, filename="../wrong.pdf")
            with self.assertRaises(ArchiveRegistrationError):
                second.preview(self.token, scope, filename="OCCUPIED.pdf")
            self.assertEqual(self.operations_count(), 0)
            receipts = []
            transfer_ids = set()
            for filing, item, pages in ((first, a, (1,)), (second, b, (1, 2))):
                reviewed = filing.preview(self.token, scope)
                receipt = filing.confirm(self.token, reviewed.operation, scope)
                self.assertEqual(filing.resume(self.token, reviewed.operation, reviewed.filename, scope), receipt)
                with filing.confirmed_placement(self.token, reviewed.operation, reviewed.filename, scope) as (placed, recheck):
                    plan = transfer.plan_copy(item.source, item.destination / reviewed.filename, binding.area.journal,
                                              authorize=lambda: True)
                    self.assertEqual(placed.operation_id, plan.operation_id)
                    self.assertEqual(placed.placement.revision, item.revision)
                    self.assertTrue(recheck())
                    transfer_ids.add(placed.operation_id)
                approval = FilingCatalogApproval(item, reviewed.operation, reviewed.filename,
                    Provenance(item.source.stem, item.revision, pages), policy.year, policy.supplier)
                kwargs = dict(policy=policy, approval=approval, check_policy=lambda value: value == policy,
                              verify_approval=lambda value: policy.rule if value == approval else None)
                self.assertEqual(filing.register_scoped_placement(self.token, scope, **kwargs),
                                 ScopedFilingReceipt(receipt.operation))
                self.assertEqual(filing.register_scoped_placement(self.token, scope, confirm_only=True, **kwargs),
                                 ScopedFilingReceipt(receipt.operation))
                receipts.append(receipt)
            self.assertNotEqual(receipts[0].operation, receipts[1].operation)
            self.assertEqual(len(transfer_ids), 2)
            with self.assertRaises(ArchiveUnavailable):
                second.resume(self.token, receipts[0].operation, receipts[1].filename, scope)
        self.assertEqual(self.operations_count(), 2)
        self.assertEqual({row.provenance.revision for row in self.catalog_rows(binding)}, {a.revision, b.revision})
        final = self.observed_files()
        self.assertEqual({path: final[path] for path in source_inventory}, source_inventory)
        self.assertEqual(final[occupied], occupied_stamp)
        self.assertEqual(set(self.rights.store.load()[1]["grants"][self.owner]),
                         {read, write, policy.register_grant(), policy.receipt_grant()})

    @_requires_catalog_registration
    def test_scoped_filing_refuses_alternate_proof_rule_and_revoked_writes(self):
        from craft_archive import transfer

        binding = self.catalog_binding()
        policy = self.scoped_catalog(binding)
        read, write = policy.filing_grants()
        filing, item, live = self.scoped_filing(policy, "proof-bound")
        _, _, unrelated = self.scoped_filing(replace(policy, approval_sha256=digest(b"foreign policy")), "unrelated")
        original = live["proof"]
        before = self.observed_files()
        self.rights.change(self.owner, [read, write, *item.grants(self.issuer)])
        with RequestScope() as scope:
            for proof in (unrelated["proof"], replace(original, rule=replace(policy.rule, revision=2)),
                          replace(original, source_stamp=())):
                live["proof"] = proof
                with self.assertRaises(ArchiveUnavailable):
                    filing.preview(self.token, scope)
            live["proof"] = original
            review = filing.preview(self.token, scope)
            replacement = replace(original, proof_sha256=digest(b"replacement proof"))
            live["proof"] = replacement
            with self.assertRaises(ArchiveUnavailable):
                filing.confirm(self.token, review.operation, scope)
            live["proof"] = original
            live["policy"] = None
            with self.assertRaises(ArchiveUnavailable):
                filing.confirm(self.token, review.operation, scope)
            live["policy"] = policy
            self.rights.change(self.owner, [read, *item.grants(self.issuer)])
            with self.assertRaises(ArchiveUnavailable):
                filing.confirm(self.token, review.operation, scope)
            self.assertEqual(self.observed_files(), before)
            self.assertEqual(self.operations_count(), 0)
            self.rights.change(self.owner, [read, write])
            publish = transfer._publish

            def expired_proof(*args):
                live["proof"] = None
                return publish(*args)

            with patch.object(transfer, "_publish", side_effect=expired_proof) as attempted:
                with self.assertRaises(ArchiveUnavailable):
                    filing.confirm(self.token, review.operation, scope)
            attempted.assert_called_once()
            self.assertFalse((item.destination / review.filename).exists())
            self.assertEqual(self.operations_count(), 1)

            live["proof"] = original
            receipt = filing.resume(self.token, review.operation, review.filename, scope)
            saved = self.observed_files()
            live["proof"] = replacement
            with self.assertRaises(ArchiveUnavailable):
                filing.resume(self.token, receipt.operation, receipt.filename, scope)
            live["proof"] = original
            self.assertEqual(filing.resume(self.token, receipt.operation, receipt.filename, scope), receipt)
            self.assertEqual(self.observed_files(), saved)
            self.assertEqual(saved[item.source], before[item.source])

    @_requires_catalog_registration
    def test_scoped_registration_reuses_one_direct_right_and_limited_receipt(self):
        from craft_app.archive_filing_catalog import ScopedFilingReceipt
        from craft_archive.intake import Intake

        binding, first = self.catalog_fixture()
        policy = self.scoped_catalog(binding)
        register = policy.register_grant()
        self.rights.change(self.owner, [self.read, self.write, register])
        second, second_approval = self.scoped_source(binding, "next-source", policy)
        third, third_approval = self.scoped_source(binding, "stale-source", policy)
        direct = self.rights.store.load()[1]["grants"][self.owner]
        foreign = uuid4().hex
        self.rights.change(foreign, direct)
        foreign_token = self.rights.issue(foreign)
        source_inventory = {path: stamp for path, stamp in self.observed_files().items() if path != binding.area.database}

        with patch.object(Intake, "resume_archive", side_effect=AssertionError("transfer replay")):
            for filing, approval in ((self.filing, first), (second, second_approval)):
                self.assertEqual(self.scoped_registration(filing, policy, approval), ScopedFilingReceipt(approval.operation))
            with self.assertRaises(ArchiveUnavailable) as stale:
                self.scoped_registration(third, policy, third_approval,
                    verify_approval=lambda _: replace(policy.rule, revision=2))
            with self.assertRaises(ArchiveUnavailable) as unrelated:
                self.scoped_registration(self.filing, policy, first, token=foreign_token, confirm_only=True)
            self.assertEqual(str(stale.exception), str(unrelated.exception))
            with self.assertRaises(ArchiveUnavailable):
                self.scoped_registration(third, policy, replace(third_approval, supplier="other"))

            first_row, second_row = sorted(self.catalog_rows(binding), key=lambda row: row.original_name.lower())
            self.assertEqual({row.provenance for row in (first_row, second_row)},
                             {first.provenance, second_approval.provenance})
            saved = self.observed_files()
            with self.assertRaises(ArchiveUnavailable):
                self.scoped_registration(self.filing, policy, first, confirm_only=True)
            self.rights.change(self.owner, [*direct, policy.receipt_grant()])
            self.assertEqual(self.scoped_registration(self.filing, policy, first, confirm_only=True),
                             ScopedFilingReceipt(first.operation))
            with self.assertRaises(ArchiveUnavailable):
                self.register_placement(binding, first, confirm_only=True)
            with self.assertRaises(ArchiveUnavailable):
                self.scoped_registration(third, policy, third_approval, confirm_only=True)

            other = replace(policy, approval_sha256=digest(b"another approved scope"))
            self.rights.change(self.owner, [*direct, other.register_grant(), other.receipt_grant()])
            with self.assertRaises(ArchiveUnavailable):
                self.scoped_registration(self.filing, other, first, confirm_only=True)
            self.assertEqual(self.observed_files(), saved)
        self.assertEqual({path: stamp for path, stamp in self.observed_files().items() if path != binding.area.database},
                         source_inventory)

    @_requires_catalog_registration
    def test_scoped_registration_rechecks_the_policy_and_provenance_at_commit(self):
        from craft_archive.catalog import Catalog

        binding, approval = self.catalog_fixture()
        policy = self.scoped_catalog(binding)
        self.rights.change(self.owner, [self.read, self.write, policy.register_grant(), policy.receipt_grant()])
        before = self.observed_files()
        apply = Catalog.register_confirmed_archive

        def late_denial(catalog, *args, before_commit, **kwargs):
            def at_commit():
                nonlocal checked, live, now
                self.assertEqual(catalog._db.execute("SELECT count(*) FROM occurrences").fetchone(), (1,))
                if reason == "policy":
                    checked = False
                elif reason == "proof":
                    live = None
                else:
                    now = policy.valid_until
                return before_commit()

            return apply(catalog, *args, before_commit=at_commit, **kwargs)

        for reason in ("policy", "proof", "expiry"):
            checked, live, now = True, policy.rule, policy.valid_from + 1
            with self.subTest(reason=reason), patch.object(Catalog, "register_confirmed_archive", late_denial), \
                    patch.object(self.rights.store, "now", lambda: now):
                with self.assertRaises(ArchiveUnavailable):
                    self.scoped_registration(self.filing, policy, approval, check_policy=lambda _: checked,
                                             verify_approval=lambda _: live)
            self.assertEqual(self.catalog_rows(binding), [])
        self.assertEqual({path: (record[0], record[2]) for path, record in self.observed_files().items()},
                         {path: (record[0], record[2]) for path, record in before.items()})

        self.assertEqual(self.scoped_registration(self.filing, policy, approval).operation, approval.operation)
        self.rights.change(self.owner, [self.read, self.write, policy.receipt_grant()])
        with self.assertRaises(ArchiveUnavailable):
            self.scoped_registration(self.filing, policy, approval, confirm_only=True)

    @_requires_catalog_registration
    def test_catalog_confirms_one_filing_after_lost_reply_and_checks_exact_read_right(self):
        from craft_archive import transfer
        from craft_archive.catalog import Catalog
        from craft_archive.intake import Intake

        binding, approval = self.catalog_fixture()
        register = approval.register_grant(binding)
        self.rights.group("registration-group", [register])
        self.rights.policy(self.owner, groups=("registration-group",))
        with self.assertRaises(ArchiveUnavailable):
            self.register_placement(binding, approval)
        self.assertEqual(self.catalog_rows(binding), [])
        self.rights.change(self.owner, [self.read, self.write, register])
        target = self.item.destination / approval.filename
        plan = transfer.plan_copy(self.path, target, binding.area.journal, authorize=lambda: True)
        before = self.observed_files()
        apply = Catalog.register_confirmed_archive

        def lose_reply(catalog, actor, confirmation, *, before_commit, **kwargs):
            def at_commit():
                self.assertTrue(self.hold_active)
                self.assertTrue(self.rights.store._lock.locked())
                self.assertEqual(self.catalog_rows(binding), [])
                for lock in (binding.verify(), transfer._journal(plan).with_suffix(".lock")):
                    with self.assertRaises(transfer.CopyError), transfer._file_lock(lock, create=False):
                        self.fail("A registration lock was released before commit")
                return before_commit()

            apply(catalog, actor, confirmation, before_commit=at_commit, **kwargs)
            raise catalog._error("register_confirmed_archive", "catalog_unconfirmed", stage="commit")

        with patch.object(Catalog, "register_confirmed_archive", lose_reply), \
                patch.object(self.rights.store, "load", side_effect=AssertionError("Authority reentry")), \
                patch.object(Intake, "resume_archive", side_effect=AssertionError("transfer replay")):
            with self.assertRaisesRegex(ArchiveRegistrationError, "Verify the same operation"):
                self.register_placement(binding, approval)

        row, = self.catalog_rows(binding)
        self.assertEqual((row.job, row.entry.path, row.entry.stamp), (plan.operation_id, target, transfer._single(target)))
        self.assertEqual((row.provenance, row.entry.year, row.entry.supplier), (approval.provenance, "2025", "synthetic"))
        confirmed = self.observed_files()
        self.assertEqual({path: record for path, record in confirmed.items() if path != binding.area.database},
                         {path: record for path, record in before.items() if path != binding.area.database})
        with self.assertRaises(ArchiveUnavailable):
            self.register_placement(binding, approval, confirm_only=True)
        wrong = replace(row, provenance=replace(row.provenance, source="another-origin"))
        read = binding.occurrence_grant(row)
        self.rights.change(self.owner, [self.read, self.write, register, binding.occurrence_grant(wrong)])
        with self.assertRaises(ArchiveUnavailable):
            self.register_placement(binding, approval, confirm_only=True)
        self.rights.change(self.owner, [self.read, self.write, read])
        with self.assertRaises(ArchiveUnavailable):
            self.register_placement(binding, approval, confirm_only=True)
        self.rights.change(self.owner, [self.read, self.write, register, read])
        self.assertEqual(self.register_placement(binding, approval, confirm_only=True), row.entry)
        self.assertEqual(self.catalog_rows(binding), [row])
        self.assertEqual(self.observed_files(), confirmed)

    @_requires_catalog_registration
    def test_catalog_denies_foreign_or_unconfirmed_provenance_and_rolls_back_expiry_at_commit(self):
        from craft_archive.catalog import Catalog

        binding, approval = self.catalog_fixture()
        register = approval.register_grant(binding)
        unrelated = replace(approval, operation=uuid4().hex)
        changed = replace(approval, provenance=replace(approval.provenance, source="unconfirmed"))
        self.rights.change(self.owner, [self.read, self.write, register,
                                       unrelated.register_grant(binding), changed.register_grant(binding)])
        foreign = uuid4().hex
        self.rights.change(foreign, [self.read, self.write, register])
        before = self.observed_files()
        with self.assertRaises(ArchiveUnavailable) as denied:
            self.register_placement(binding, approval, token=self.rights.issue(foreign))
        with self.assertRaises(ArchiveUnavailable) as missing:
            self.register_placement(binding, unrelated)
        self.assertEqual(str(denied.exception), str(missing.exception))
        with self.assertRaises(ArchiveUnavailable):
            self.register_placement(binding, changed, check_approval=lambda value: value == approval)

        initial = self.rights.store.now()
        self.rights.policy(self.owner, valid_until=initial + 10)
        apply = Catalog.register_confirmed_archive

        def late_denial(catalog, *args, before_commit, **kwargs):
            def at_commit():
                nonlocal now, approved
                self.assertEqual(catalog._db.execute("SELECT count(*) FROM occurrences").fetchone(), (1,))
                if denial == "expiry":
                    now += 11
                else:
                    approved = False
                return before_commit()

            return apply(catalog, *args, before_commit=at_commit, **kwargs)

        for denial in ("expiry", "withdrawn-approval"):
            now, approved = initial, True
            with self.subTest(denial=denial), patch.object(Catalog, "register_confirmed_archive", late_denial), \
                    patch.object(self.rights.store, "now", lambda: now):
                with self.assertRaises(ArchiveUnavailable):
                    self.register_placement(binding, approval, check_approval=lambda value: approved and value == approval)
            self.assertEqual(self.catalog_rows(binding), [])
        after = self.observed_files()
        self.assertEqual({path: (record[0], record[2]) for path, record in after.items()},
                         {path: (record[0], record[2]) for path, record in before.items()})

    @_requires_catalog_registration
    def test_catalog_orders_concurrent_revocation_and_refuses_a_reused_area_lock(self):
        from craft_archive.catalog import Catalog

        binding, approval = self.catalog_fixture()
        self.rights.change(self.owner, [self.read, self.write, approval.register_grant(binding)])
        before = self.observed_files()

        def same_lock(_reference):
            from craft_archive.transfer import _file_lock

            return _file_lock(binding.verify(), create=False)

        with patch.object(self.filing, "_pin_assignment", same_lock), self.assertRaises(ArchiveUnavailable):
            self.register_placement(binding, approval)
        self.assertEqual(self.observed_files(), before)
        started = Event()
        apply = Catalog.register_confirmed_archive

        def revoke():
            started.set()
            self.rights.change(self.owner, [self.read, self.write])

        with ThreadPoolExecutor(max_workers=1) as executor:
            def concurrently(catalog, *args, before_commit, **kwargs):
                def at_commit():
                    nonlocal revocation
                    revocation = executor.submit(revoke)
                    self.assertTrue(started.wait(5))
                    self.assertFalse(revocation.done())
                    return before_commit()

                return apply(catalog, *args, before_commit=at_commit, **kwargs)

            revocation = None
            with patch.object(Catalog, "register_confirmed_archive", concurrently):
                entry = self.register_placement(binding, approval)
            revocation.result(timeout=5)

        row, = self.catalog_rows(binding)
        self.assertEqual(row.entry, entry)
        self.rights.change(self.owner, [self.read, self.write, binding.occurrence_grant(row)])
        with self.assertRaises(ArchiveUnavailable):
            self.register_placement(binding, approval, confirm_only=True)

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
