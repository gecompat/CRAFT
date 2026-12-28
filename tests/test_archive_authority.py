"""Synthetic, local checks for the optional Archive authority boundary."""

import builtins
from concurrent.futures import CancelledError
import importlib.util
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from reportlab.pdfgen.canvas import Canvas

from craft_app.accounts import LocalAccounts
from craft_app.archive import ArchiveService, ArchiveUnavailable, open_archive
from craft_app.service import Catalog, Rights, digest
from craft_app.store import Store
from craft_shared.request import RequestScope


class ArchiveOptionalTests(unittest.TestCase):
    def test_base_operates_without_archive(self):
        original = builtins.__import__

        def absent(name, *args, **kwargs):
            if name.startswith("craft_archive"):
                raise ModuleNotFoundError(name="craft_archive")
            return original(name, *args, **kwargs)

        with TemporaryDirectory() as directory:
            rights = Rights(Store())
            rights.change("synthetic", [])
            issuer = rights.store.load()[1]["issuer"]
            token = rights.issue("synthetic")
            with patch("builtins.__import__", side_effect=absent):
                self.assertIsNone(open_archive(rights.store, issuer, directory))
                catalog = Catalog(Store(), rights, directory)
                self.assertEqual(catalog.search(token, "synthetic", "exact")["hits"], [])


@unittest.skipUnless(importlib.util.find_spec("craft_archive"), "Optional local Archive package required")
class ArchiveAuthorityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rights = Rights(Store())
        accounts = LocalAccounts(rights)
        cls.password = uuid4().hex
        operator = ("fixture-admin", uuid4().hex)
        accounts.provision(operator[0], "Fixture administrator", operator[1], first=True, separate_admin=True)
        cls.reader = accounts.provision("reader-example", "Fixture reader", cls.password, admin=operator)
        cls.other = accounts.provision("other-example", "Other fixture reader", cls.password, admin=operator)
        cls.initial = rights.store.load()[1]

    def setUp(self):
        from craft_archive.intake import Assignment
        from craft_archive.scans import Page

        self.root = Path(self.enterContext(TemporaryDirectory(prefix="archive-fixture-"))).resolve()
        self.rights = Rights(Store())
        self.rights.store.commit(0, self.initial)
        self.token = LocalAccounts(self.rights).sign_in("reader-example", self.password)
        self.other_token = LocalAccounts(self.rights).sign_in("other-example", self.password)
        issuer = self.initial["issuer"]
        self.adapter = ArchiveService(self.rights.store, issuer, self.root)
        self.original = self.make_pdf()
        path = self.root / "source.pdf"
        path.write_bytes(self.original)
        self.assignment = Assignment("scan", path, "reviewed-rule", digest(self.original),
                                     action="copy", targets=(self.root / "unused-copy.pdf",))
        self.pages = [Page("scan", page, self.assignment.revision, page) for page in (1, 2)]
        self.handle, self.filing = self.adapter.bind(self.assignment, self.pages)
        self.revision, self.grants = self.adapter.assign(self.handle, {"first": [1], "second": [2]})
        self.rights.change(self.reader, list(self.grants["first"].values()))

    @staticmethod
    def make_pdf():
        buffer = BytesIO()
        pdf = Canvas(buffer, pagesize=(72, 72))
        for color, value in ((1, "Bicycle"), (0, "Penguin")):
            pdf.setFillColorRGB(color, 0, 1-color)
            pdf.rect(0, 0, 72, 72, fill=1, stroke=0)
            pdf.setFillColorRGB(1, 1, 1)
            pdf.drawString(5, 25, value)
            pdf.showPage()
        pdf.save()
        return buffer.getvalue()

    def read(self, letter="first", action="preview", **kwargs):
        with RequestScope() as scope:
            return self.adapter.read(self.token, self.handle, letter, self.revision, action, scope, **kwargs)

    def begin(self):
        with RequestScope() as scope:
            return self.adapter.begin_ocr(self.token, self.handle, "first", self.revision, scope)

    def finish(self, job, token=None):
        with RequestScope() as scope:
            return self.adapter.finish_ocr(token or self.token, self.handle, job, ["Bicycle"], scope)

    def test_only_one_logical_letter_reaches_reader_and_worker(self):
        from PIL import Image

        result = self.read()
        self.assertEqual(set(result), {"revision", "pages"})
        page, = result["pages"]
        self.assertEqual(set(page), {"page", "rotation", "image"})
        with Image.open(BytesIO(page["image"])) as rendered:
            self.assertEqual(rendered.convert("RGB").getpixel((2, 2)), (255, 0, 0))
        self.assertEqual(self.read(action="search", query="Bicycle")["pages"][0]["text"].strip(), "Bicycle")
        self.assertEqual(self.read(action="search", query="Penguin")["pages"], [])
        with self.assertRaises(PermissionError):
            self.read("second")
        job, work = self.begin()
        self.assertEqual(work, result["pages"])
        self.assertEqual(self.finish(job)["pages"][0]["text"], "Bicycle")
        with self.assertRaises(PermissionError):
            self.finish(job)
        self.assertNotIn("Bicycle", str(self.rights.store.load()))
        self.assertNotIn("source.pdf", str(self.rights.store.load()))

    def test_ordinary_rights_change_during_read_applies_on_next_request(self):
        render = self.adapter._pages

        def revoke(*args, **kwargs):
            self.rights.change(self.reader, [])
            return render(*args, **kwargs)

        with patch.object(self.adapter, "_pages", side_effect=revoke):
            self.assertEqual(len(self.read()["pages"]), 1)
        with self.assertRaises(PermissionError):
            self.read()
        self.rights.group("reviewers", [self.grants["first"]["preview"]])
        self.rights.policy(self.reader, groups=("reviewers",))
        self.assertEqual(len(self.read()["pages"]), 1)
        self.rights.policy(self.reader, groups=("reviewers",), valid_until=self.rights.store.now() - 1)
        with self.assertRaises(PermissionError):
            self.read()

    def test_source_change_and_resplit_block_delivery(self):
        checks = []
        with RequestScope() as scope:
            self.adapter.read(self.token, self.handle, "first", self.revision, "preview", scope,
                              before_send=checks.append)
            self.assignment.source.write_bytes(b"synthetic replacement")
            with self.assertRaises(PermissionError):
                checks.pop()()
        self.assignment.source.write_bytes(self.original)
        job, _ = self.begin()

        def resplit(_verify):
            self.adapter.assign(self.handle, {"first": [2], "second": [1]})

        with self.assertRaises(PermissionError):
            self.read(before_send=resplit)
        with self.assertRaises(PermissionError):
            self.read(action="search", query="Bicycle")
        with self.assertRaises(PermissionError):
            self.finish(job)
        self.revision += 1
        with self.assertRaises(PermissionError):
            self.read()

    def test_ocr_completion_uses_fresh_rights_and_job_identity(self):
        self.rights.change(self.other, list(self.grants["first"].values()))
        job, _ = self.begin()
        with self.assertRaises(PermissionError):
            self.finish(job, self.other_token)
        self.assertEqual(self.finish(job)["pages"][0]["text"], "Bicycle")
        job, _ = self.begin()
        self.rights.change(self.reader, [])
        self.rights.change(self.reader, list(self.grants["first"].values()))
        with self.assertRaises(PermissionError):
            self.finish(job)
        job, _ = self.begin()
        self.adapter.cancel_ocr(job)
        with self.assertRaises(PermissionError):
            self.finish(job)
        with RequestScope() as scope:
            scope.cancel()
            with self.assertRaises(CancelledError) as cancelled:
                self.adapter.begin_ocr(self.token, self.handle, "first", self.revision, scope)
        self.assertEqual(self.adapter.diagnostic(cancelled.exception.reference).cause, "cancelled")

    def test_rebinding_the_job_key_does_not_inherit_grants(self):
        old_handle = self.handle
        job, _ = self.begin()
        self.handle, current_filing = self.adapter.bind(self.assignment, self.pages)
        self.revision, _ = self.adapter.assign(self.handle, {"first": [1], "second": [2]})
        self.assertFalse(set(current_filing.values()) & set(self.filing.values()))
        with self.assertRaises(PermissionError):
            self.read()
        with RequestScope() as scope:
            with self.assertRaises(PermissionError):
                self.adapter.finish_ocr(self.token, old_handle, job, ["Bicycle"], scope)

    def test_independent_filing_and_foreign_authority(self):
        with RequestScope() as scope:
            with self.assertRaises(PermissionError):
                self.adapter.review_filing(self.token, self.handle, scope)
        self.rights.change(self.reader, [self.filing["inspect"]])
        with RequestScope() as scope:
            with self.assertRaises(PermissionError):
                self.adapter.review_filing(self.token, self.handle, scope)
        self.rights.change(self.reader, list(self.filing.values()))
        with RequestScope() as scope:
            self.assertEqual(self.adapter.review_filing(self.token, self.handle, scope),
                             {"source_revision": digest(self.original)})
        self.assertFalse(self.assignment.targets[0].exists())
        self.assertEqual(self.assignment.source.read_bytes(), self.original)
        foreign = Rights(Store())
        foreign.change(self.reader, list(self.filing.values()))
        with self.assertRaises(PermissionError):
            ArchiveService(foreign.store, self.initial["issuer"], self.root)
        version, state = self.rights.store.load()
        state["issuer"] = uuid4().hex
        self.rights.store.commit(version, state)
        with RequestScope() as scope:
            with self.assertRaises(PermissionError):
                self.adapter.review_filing(self.token, self.handle, scope)

    def test_no_sheet_opt_in_preserves_existing_bind_and_filing(self):
        from craft_archive import scans

        self.rights.change(self.reader, list(self.filing.values()))
        with RequestScope() as scope:
            self.assertIsNone(self.adapter.review_sheets(self.token, self.handle, scope))
            self.assertEqual(self.adapter.review_filing(self.token, self.handle, scope),
                             {"source_revision": self.assignment.revision})
            if not hasattr(scans.ScanBatch, "sheet_review"):
                with self.assertRaises(ArchiveUnavailable) as unavailable:
                    self.adapter.bind(self.assignment, self.pages, sheet_evidence=object())
                event = self.adapter.diagnostic(unavailable.exception.reference)
                self.assertEqual(event.cause, "sheet_review_unsupported")
                self.assertIsNone(self.adapter.review_sheets(self.token, self.handle, scope))

    def test_sheet_review_is_bound_to_source_and_current_whole_file_inspection(self):
        from craft_archive import scans

        if not hasattr(scans, "SheetEvidence"):
            self.skipTest("Archive sheet review required")
        evidence = scans.SheetEvidence(order_sheets=3, multiple_feed=True)
        handle, grants = self.adapter.bind(self.assignment, self.pages, sheet_evidence=evidence)
        _, letters = self.adapter.assign(handle, {"first": [1], "second": [2]})
        self.rights.change(self.reader, list(letters["first"].values()))

        def lookup(handle=handle, token=self.token):
            with RequestScope() as scope:
                return self.adapter.review_sheets(token, handle, scope)

        with self.assertRaises(ArchiveUnavailable) as denied:
            lookup()
        with self.assertRaises(ArchiveUnavailable) as missing:
            lookup(self.handle)
        self.assertEqual(str(denied.exception), str(missing.exception))
        denied_event = self.adapter.diagnostic(denied.exception.reference)
        self.assertEqual((denied_event.component, denied_event.operation, denied_event.cause),
                         ("archive", "review_sheets", "access"))

        self.rights.change(self.reader, [grants["inspect"]])
        report = lookup()
        self.assertIsInstance(report, scans.SheetReview)
        self.assertEqual((report.order_sheets, report.separator_sheets, report.observed_sheets),
                         (3, None, 2))
        self.assertTrue(report.issues)
        with self.assertRaises(ArchiveUnavailable):
            lookup(token=self.other_token)

        with self.assertRaises(ArchiveUnavailable) as invalid:
            self.adapter.bind(self.assignment, self.pages, sheet_evidence={"order_sheets": 3})
        self.assertEqual(self.adapter.diagnostic(invalid.exception.reference).cause, "input")
        self.assertEqual(lookup(), report)

        self.assignment.source.write_bytes(b"synthetic replacement")
        with self.assertRaises(ArchiveUnavailable) as changed:
            lookup()
        self.assertEqual(self.adapter.diagnostic(changed.exception.reference).cause, "source_revision")
        self.assignment.source.write_bytes(self.original)

        data = self.adapter._data

        def revoke_after_read(entry):
            original = data(entry)
            self.rights.change(self.reader, [])
            return original

        def broken_sink(_event):
            raise RuntimeError("opaque sink detail")

        with (patch.object(self.adapter, "_data", side_effect=revoke_after_read),
              patch.object(self.adapter, "_diagnostic_sink", broken_sink),
              self.assertRaises(ArchiveUnavailable) as revoked):
            lookup()
        self.assertEqual(str(revoked.exception), str(missing.exception))
        self.assertEqual(self.adapter.diagnostic(revoked.exception.reference).cause, "access")

        replacement, current = self.adapter.bind(self.assignment, self.pages)
        self.rights.change(self.reader, [grants["inspect"]])
        with self.assertRaises(ArchiveUnavailable) as stale:
            lookup()
        self.assertEqual(str(stale.exception), str(missing.exception))
        with self.assertRaises(ArchiveUnavailable):
            lookup(replacement)
        self.rights.change(self.reader, [current["inspect"]])
        self.assertIsNone(lookup(replacement))
        self.assertEqual(self.assignment.source.read_bytes(), self.original)
        self.assertFalse(self.assignment.targets[0].exists())

    def test_diagnostics_do_not_reveal_denied_or_missing_objects(self):
        with self.assertRaises(ArchiveUnavailable) as denied:
            self.read("second")
        with self.assertRaises(ArchiveUnavailable) as missing:
            self.read("unknown")
        self.assertEqual(str(denied.exception), str(missing.exception))
        denied_event = self.adapter.diagnostic(denied.exception.reference)
        missing_event = self.adapter.diagnostic(missing.exception.reference)
        self.assertEqual((denied_event.component, denied_event.operation, denied_event.cause),
                         ("archive", "read", "access"))
        self.assertEqual(missing_event.cause, "binding")
        self.assertNotEqual(denied_event.reference, missing_event.reference)
        self.assertNotIn("source.pdf", repr(denied_event))

    def test_unknown_error_and_failed_diagnostic_sink_keep_safe_local_record(self):
        def broken_sink(_event):
            raise RuntimeError("opaque sink detail")

        with (patch.object(self.adapter, "_diagnostic_sink", broken_sink),
              patch.object(self.adapter, "_pages", side_effect=RuntimeError("opaque renderer detail")),
              self.assertRaises(ArchiveUnavailable) as stopped):
            self.read()
        event = self.adapter.diagnostic(stopped.exception.reference)
        self.assertEqual(event.cause, "unknown")
        self.assertEqual(event.message, "The cause could not be determined.")
        self.assertNotIn("opaque", repr(event))
        self.assertNotIn("opaque", str(stopped.exception))
