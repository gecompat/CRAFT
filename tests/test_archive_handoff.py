"""Exercise the local CRAFT catalog call with confirmed fictional outputs."""

from concurrent.futures import CancelledError
from contextlib import closing, contextmanager
from dataclasses import replace
import importlib.util
import multiprocessing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from craft_app.archive import ArchiveRegistrationError, ArchiveService, ArchiveUnavailable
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


REGISTER_GRANT = "fixture-register"


def broken_sink(_):
    raise OSError("synthetic private sink failure")


class Fixture:
    def __init__(self, home, *, actor="operator", seed=None):
        self.home, self.actor = home, actor
        self.inbox, target_root, journal = (home / n for n in ("inbox", "archive", "journal"))
        for directory in (self.inbox, target_root, journal):
            directory.mkdir(mode=0o700, exist_ok=True)
        self.area = CatalogArea(target_root, home / "catalog.sqlite", journal)
        self.rights = Rights(Store())
        if seed is None:
            self.rights.change(actor, ())
            self.rights.change("reader", ())
        else:
            self.rights.store.commit(0, seed)
        _, state = self.rights.store.load()
        self.token = self.rights.issue(actor)
        self.reader = self.rights.issue("reader")
        self.adapter = ArchiveService(self.rights.store, state["issuer"], self.inbox, diagnostic_sink=broken_sink)
        self.source = self.inbox / (actor + ".fixture")
        self.original = b"Synthetic scan with three pages."
        self.source.write_bytes(self.original)
        revision, stamp = transfer.inspect_source(self.source, authorize=lambda: True)
        target = target_root / (actor + "-letter.fixture")
        assignment = Assignment("scan-" + actor, self.source, "fixture-rule", revision,
                                action="copy", targets=(target,))
        pages = [Page(assignment.key, i, revision, i) for i in (1, 2, 3)]
        handle, filing = self.adapter.bind(assignment, pages)
        self.grants = (filing["inspect"], filing["copy"], REGISTER_GRANT)
        self.rights.change(actor, self.grants)
        version, _ = self.adapter.assign(handle, {"letter": (3, 1)}, pending=(2,))
        batch_source = BatchSource(assignment.key, self.source, revision, stamp, 3)
        batch = BatchArchive(self.adapter._binding(handle).scan, batch_source, journal,
                             current_source=lambda: batch_source, load_approval=self.load_document,
                             authorize=self.authorize_document)
        key = uuid4().hex
        output = ("Synthetic approved output for " + actor).encode()
        document = DocumentApproval(key, batch.layout, batch_source, "letter", target, "fixture-rule",
                                    digest(output), output)
        self.approval = CatalogApproval(actor, handle, version, document, (3, 1), self.grants, "2025", "vendor")
        self.key = key
        with transfer._file_lock(_area_lock_path(self.area, transfer)):
            result = batch.store(actor, key)
        if result.status != "stored":
            raise AssertionError("Synthetic deposit not confirmed.")
        self.placement = result.placement
        self.before = self.file_evidence()

    def authorize_document(self, actor, source, requested, pages, actions):
        current, labels, _, _ = self.rights.session(self.token)
        return (actor == current and source == self.approval.document.source
                and requested == self.approval.document and pages == (3, 1)
                and actions == ("inspect", "copy") and set(self.grants[:2]) <= labels)

    def load_document(self, actor, key):
        record = self.load(actor, key)
        return record.document if record else None

    def load(self, actor, key):
        if self.approval and actor == self.approval.actor and key == self.approval.document.approval_id:
            return self.approval
        return None

    def register(self, *, token=None, key=None):
        with RequestScope() as scope:
            return self.adapter.register_batch_document(token or self.token, key or self.key, scope,
                                                        area=self.area, load_approval=self.load)

    def rows(self):
        with closing(sqlite3.connect(self.area.database.as_uri() + "?mode=ro", uri=True)) as db:
            return db.execute("SELECT key, job, metadata FROM occurrences ORDER BY key").fetchall()

    def file_evidence(self):
        return (transfer.inspect_source(self.source, authorize=lambda: True),
                transfer.inspect_source(self.placement.path, authorize=lambda: True),
                {path.name: digest(path.read_bytes()) for path in self.area.journal.glob("*.json")})


def require(condition):
    if not condition:
        raise AssertionError("Unexpected peer outcome.")


def peer_process(channel, home, seed):
    try:
        fixture = Fixture(home, actor="operator-b", seed=seed)
        channel.send(("ready", fixture.placement.key))
        while channel.poll(30):
            command = channel.recv()
            if command == "contend":
                try:
                    fixture.register()
                except ArchiveRegistrationError as error:
                    diagnostic = fixture.adapter.diagnostic(error.reference)
                    require(diagnostic.stage == "caller_lease")
                    require(diagnostic.cause == "exclusive_control_unconfirmed")
                else:
                    raise AssertionError("Concurrent registration was admitted.")
                require(all(row[0] != fixture.placement.key for row in fixture.rows()))
                channel.send(("blocked",))
            elif command == "register":
                first = fixture.register()
                require(fixture.register() == first)
                require(fixture.file_evidence() == fixture.before)
                channel.send(("registered", first.key))
                return
            else:
                raise AssertionError("Unexpected peer command.")
        raise AssertionError("Peer command timed out.")
    except Exception as error:
        try:
            channel.send(("error", type(error).__name__))
        except OSError:
            pass
        raise SystemExit(1) from None
    finally:
        channel.close()


@unittest.skipUnless(importlib.util.find_spec("craft_archive"), "Optional local Archive package required")
class ArchiveHandoffTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name).resolve()

    def test_only_the_approved_placement_can_be_registered_and_replayed(self):
        fixture = Fixture(self.home)

        def lost_confirmation():
            fixture.register()
            raise ConnectionError

        with self.assertRaises(ConnectionError):
            lost_confirmation()
        first_rows = fixture.rows()
        entry = fixture.register()
        self.assertEqual(fixture.register(), entry)
        self.assertEqual(fixture.rows(), first_rows)
        self.assertEqual(entry.path, fixture.placement.path)
        self.assertEqual(entry.revision, fixture.placement.revision)
        self.assertIn('"pages": [3, 1]', first_rows[0][2])
        self.assertEqual(fixture.file_evidence(), fixture.before)

    def test_hidden_and_missing_approvals_use_the_same_response(self):
        fixture = Fixture(self.home)
        with self.assertRaises(ArchiveUnavailable) as hidden:
            fixture.register(token=fixture.reader)
        with self.assertRaises(ArchiveUnavailable) as missing:
            fixture.register(key=uuid4().hex)
        self.assertEqual(str(hidden.exception), str(missing.exception))
        self.assertFalse(fixture.area.database.exists())

    def test_existing_filing_labels_from_another_handle_are_refused(self):
        fixture = Fixture(self.home)
        other = fixture.inbox / "separate.fixture"
        other.write_bytes(b"Synthetic separate archive job.")
        revision = digest(other.read_bytes())
        assignment = Assignment("separate-job", other, "fixture-rule", revision,
                                action="copy", targets=(fixture.area.root / "separate-output.fixture",))
        handle, filing = fixture.adapter.bind(assignment, [Page(assignment.key, 1, revision, 1)])
        self.assertNotEqual(handle, fixture.approval.handle)
        foreign = (filing["inspect"], filing["copy"], fixture.grants[2])
        self.assertNotEqual(foreign[:2], fixture.grants[:2])
        fixture.rights.change(fixture.actor, foreign)
        self.assertLessEqual(set(foreign), fixture.rights.session(fixture.token)[1])
        fixture.approval = replace(fixture.approval, grants=foreign)
        with self.assertRaises(ArchiveUnavailable) as denied:
            fixture.register()
        with self.assertRaises(ArchiveUnavailable) as missing:
            fixture.register(key=uuid4().hex)
        self.assertEqual(str(denied.exception), str(missing.exception))
        self.assertFalse(fixture.area.database.exists())
        self.assertEqual(fixture.file_evidence(), fixture.before)

    def test_unavailable_approval_store_has_unknown_cause_and_neutral_output(self):
        fixture = Fixture(self.home)
        with self.assertRaises(ArchiveUnavailable) as missing:
            fixture.register(key=uuid4().hex)
        with patch.object(fixture, "load", side_effect=OSError("synthetic private lookup error")):
            with self.assertRaises(ArchiveUnavailable) as failed:
                fixture.register()
        self.assertEqual(str(failed.exception), str(missing.exception))
        event = fixture.adapter.diagnostic(failed.exception.reference)
        self.assertEqual(event.cause, "unknown")
        self.assertEqual(event.public_message, str(failed.exception))
        self.assertNotIn("lookup error", repr(event))
        self.assertFalse(fixture.area.database.exists())

    def test_replaced_target_and_changed_source_are_refused(self):
        fixture = Fixture(self.home)
        replacement = fixture.placement.path.with_suffix(".new")
        replacement.write_bytes(fixture.placement.path.read_bytes())
        replacement.replace(fixture.placement.path)
        with self.assertRaises(ArchiveRegistrationError) as failure:
            fixture.register()
        self.assertEqual(fixture.adapter.diagnostic(failure.exception.reference).cause, "placement_unverified")
        self.assertEqual(fixture.rows(), [])
        self.assertEqual(fixture.source.read_bytes(), fixture.original)

        other = self.home / "other-area"
        other.mkdir(mode=0o700)
        fixture = Fixture(other)
        fixture.source.write_bytes(b"synthetic new revision")
        with self.assertRaises(ArchiveRegistrationError) as failure:
            fixture.register()
        self.assertEqual(fixture.adapter.diagnostic(failure.exception.reference).stage, "verify_placement")
        self.assertEqual(fixture.rows(), [])
        self.assertTrue(fixture.placement.path.is_file())

    def test_changed_approval_target_or_layout_is_never_used(self):
        fixture = Fixture(self.home)
        approved = fixture.approval
        fixture.approval = replace(approved, document=replace(approved.document,
                                                              target=fixture.area.root / "other.fixture"))
        with self.assertRaises(ArchiveRegistrationError):
            fixture.register()
        fixture.approval = approved
        fixture.adapter.assign(approved.handle, {"letter": (1, 3)}, pending=(2,))
        with self.assertRaises(ArchiveUnavailable):
            fixture.register()
        self.assertEqual(fixture.rows(), [])
        self.assertEqual(fixture.file_evidence(), fixture.before)

    def test_late_revocation_rolls_back_the_candidate_entry(self):
        fixture = Fixture(self.home)
        original = Catalog._register

        def revoke(catalog, *args, **kwargs):
            result = original(catalog, *args, **kwargs)
            fixture.rights.change(fixture.actor, fixture.grants[:2])
            return result

        with patch.object(Catalog, "_register", revoke), self.assertRaises(ArchiveUnavailable):
            fixture.register()
        self.assertEqual(fixture.rows(), [])
        self.assertEqual(fixture.file_evidence(), fixture.before)
        with self.assertRaises(ArchiveUnavailable):
            fixture.register()
        fixture.rights.change(fixture.actor, fixture.grants)
        self.assertEqual(fixture.register().key, fixture.placement.key)

    def test_cancellation_after_candidate_write_rolls_back(self):
        fixture = Fixture(self.home)
        original = Catalog._register
        with RequestScope() as scope:
            def cancel(catalog, *args, **kwargs):
                result = original(catalog, *args, **kwargs)
                scope.cancel()
                return result

            with patch.object(Catalog, "_register", cancel):
                with self.assertRaises(CancelledError) as error:
                    fixture.adapter.register_batch_document(fixture.token, fixture.key, scope,
                                                             area=fixture.area, load_approval=fixture.load)
        self.assertEqual(fixture.adapter.diagnostic(error.exception.reference).cause, "cancelled")
        self.assertEqual(fixture.rows(), [])
        self.assertEqual(fixture.file_evidence(), fixture.before)

    def test_catalog_failure_and_diagnostic_recording_failure_preserve_files(self):
        fixture = Fixture(self.home)
        original = Catalog._register

        def fail(catalog, *args, **kwargs):
            original(catalog, *args, **kwargs)
            raise sqlite3.OperationalError("synthetic private detail")

        class FailingBuffer:
            def append(self, value):
                raise OSError("synthetic logging outage")

        with patch.object(Catalog, "_register", fail):
            with self.assertRaises(ArchiveRegistrationError) as failure:
                fixture.register()
            event = fixture.adapter.diagnostic(failure.exception.reference)
            self.assertEqual((event.component, event.operation, event.stage, event.cause),
                             ("archive", "register_batch_document", "catalog", "unknown"))
            self.assertEqual(event.message, str(failure.exception))
            self.assertEqual(event.public_message, str(failure.exception))
            self.assertNotIn("private", repr(event))
            self.assertNotIn(str(fixture.placement.path), repr(event))
            with patch.object(fixture.adapter, "_diagnostics", FailingBuffer()):
                with self.assertRaises(ArchiveRegistrationError) as unrecorded:
                    fixture.register()
            self.assertIsNone(unrecorded.exception.reference)
            self.assertEqual(str(unrecorded.exception), str(failure.exception))
        self.assertEqual(fixture.rows(), [])
        self.assertEqual(fixture.file_evidence(), fixture.before)
        self.assertEqual(fixture.register().key, fixture.placement.key)

    def test_distinct_craft_callers_share_the_area_lease_through_commit(self):
        authority = Rights(Store())
        for actor in ("operator-a", "operator-b"):
            authority.change(actor, ())
        authority.change("reader", ())
        _, seed = authority.store.load()
        fixture = Fixture(self.home, actor="operator-a", seed=seed)
        context = multiprocessing.get_context("spawn")
        caller, endpoint = context.Pipe()
        child = context.Process(target=peer_process, args=(endpoint, self.home, seed))

        def receive(expected):
            self.assertTrue(caller.poll(30), "Peer response timed out.")
            reply = caller.recv()
            self.assertEqual(reply[0], expected)
            return reply[1:]

        try:
            child.start()
            endpoint.close()
            peer, = receive("ready")
            original = Catalog._transaction

            @contextmanager
            def during_commit(catalog, *, write):
                with original(catalog, write=write):
                    yield
                if write:
                    caller.send("contend")
                    receive("blocked")

            # SQLite has committed; A still holds the CRAFT caller lease.
            with patch.object(Catalog, "_transaction", during_commit):
                self.assertEqual(fixture.register().key, fixture.placement.key)
            self.assertEqual([row[0] for row in fixture.rows()], [fixture.placement.key])
            caller.send("register")
            self.assertEqual(receive("registered"), (peer,))
            child.join(timeout=15)
            self.assertEqual(child.exitcode, 0)
            rows = fixture.rows()
            self.assertEqual({row[0] for row in rows}, {fixture.placement.key, peer})
            self.assertEqual(len({row[1] for row in rows}), 2)
            self.assertEqual(fixture.source.read_bytes(), fixture.original)
        finally:
            caller.close()
            endpoint.close()
            if child.pid is not None:
                if child.is_alive():
                    child.terminate()
                    child.join(timeout=10)
                if child.is_alive():
                    child.kill()
                    child.join(timeout=10)
                self.assertFalse(child.is_alive())
                child.close()
