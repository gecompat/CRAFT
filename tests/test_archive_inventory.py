"""Use real CRAFT grants and a registered synthetic archive for area preview."""

from contextlib import contextmanager, nullcontext
from dataclasses import replace
import importlib.util
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from craft_app.archive import ArchiveService, ArchiveUnavailable
from craft_shared.request import RequestScope

from test_archive_handoff import Fixture, REGISTER_GRANT

if importlib.util.find_spec("craft_archive"):
    from craft_app.archive_inventory import BatchExceptionProof, CatalogPreviewBinding, ConfirmedBatchExceptionProof
    from craft_archive import reclassify, transfer
    from craft_archive.batches import BatchArchive
    from craft_archive.catalog import Catalog, _decode
    from craft_archive.scans import Page


@unittest.skipUnless(importlib.util.find_spec("craft_archive"), "Optional local Archive package required")
class ArchiveInventoryTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        home = Path(temporary.name).resolve() / "private"
        if os.name == "nt":
            from test_local_install_starter import create_windows_fixture
            create_windows_fixture(home)
        else:
            home.mkdir(mode=0o700)

        self.owner = Fixture(home)
        self.item = self.owner.register()
        self.other = Fixture(home, actor="other-actor")
        self.other.register()
        self.binding = CatalogPreviewBinding.bind(self.owner.area, self.owner.adapter._issuer, self.owner.actor)
        self.rule = reclassify.Rule("next-rule", by_supplier=True)
        target = self.rule.target(self.owner.area.root, self.item)
        target.parent.mkdir(parents=True, mode=0o700)
        _, _, raw = next(row for row in self.owner.rows() if row[0] == self.item.key)
        self.original = _decode(raw)
        self.occurrence = self.binding.occurrence_grant(self.original)
        self.target = self.binding.target_grant(target)
        self.labels = self.binding.area_grant, self.occurrence, self.target
        self.before = (self.owner.file_evidence(), self.other.file_evidence(),
                       transfer.inspect_source(self.owner.area.database, authorize=lambda: True))

    def tearDown(self):
        self.assertEqual(self.before[:2], (self.owner.file_evidence(), self.other.file_evidence()))
        if hasattr(self, "expected_rows"):
            self.assertEqual(self.owner.rows(), self.expected_rows)
        else:
            self.assertEqual(self.before[2], transfer.inspect_source(self.owner.area.database, authorize=lambda: True))

    def preview(self, *, token=None, deliver=None, rule=None, exception_actions=False, **options):
        with RequestScope() as scope:
            return self.owner.adapter.preview_inventory(
                self.owner.token if token is None else token, scope,
                binding=self.binding, rule=self.rule if rule is None else rule,
                deliver=deliver or (lambda result: result), exception_actions=exception_actions, **options,
            )

    def test_explicit_area_occurrence_and_target_permissions(self):
        rights, actor = self.owner.rights, self.owner.actor
        rights.group("inherited-preview", self.labels)
        rights.policy(actor, groups=("inherited-preview",))
        with patch("craft_app.archive_inventory.Catalog", wraps=Catalog) as opened:
            with self.assertRaises(ArchiveUnavailable):
                self.preview()
            with self.assertRaises(ArchiveUnavailable):
                self.preview(token=self.owner.reader)
            opened.assert_not_called()

        rights.change(actor, (self.binding.area_grant, self.occurrence))
        self.assertEqual(self.preview(), {"files": []})
        rights.change(actor, (self.binding.area_grant, self.target))
        self.assertEqual(self.preview(), {"files": []})

        rights.change(actor, self.labels)
        self.assertEqual(self.preview(), {"files": [
            {"current": "operator-letter.fixture", "proposed": "2025/vendor/operator-letter.fixture",
             "status": "proposed"},
        ]})
        # The second real catalog row shares the root and stays invisible.
        self.assertEqual(len(self.owner.rows()), 2)
        target_parent = self.rule.target(self.owner.area.root, self.item).parent
        target_parent.rename(target_parent.with_name("replaced-vendor"))
        target_parent.mkdir(mode=0o700)
        self.assertEqual(self.preview(), {"files": []})
        rights.change(actor, ())
        with self.assertRaises(ArchiveUnavailable):
            self.preview()

    def test_revocation_after_calculation_prevents_delivery(self):
        rights, actor = self.owner.rights, self.owner.actor
        rights.change(actor, self.labels)
        compute = reclassify.preview
        delivered = []

        def revoke(*args, **kwargs):
            result = compute(*args, **kwargs)
            self.assertEqual(len(result), 1)
            rights.change(actor, self.labels[:2])
            return result

        with patch.object(reclassify, "preview", side_effect=revoke):
            provider = Mock()
            with self.assertRaises(ArchiveUnavailable):
                self.preview(deliver=delivered.append, pin_delivery=provider)
        self.assertEqual(delivered, [])
        provider.assert_not_called()
        self.assertEqual(self.preview(), {"files": []})

    def test_delivery_grant_ceiling_limits_two_independently_authorized_occurrences(self):
        rights, actor = self.owner.rights, self.owner.actor
        _, _, raw = next(row for row in self.owner.rows() if row[0] != self.original.entry.key)
        second = _decode(raw)
        second_read = self.binding.occurrence_grant(second)
        second_target = self.binding.target_grant(self.rule.target(self.owner.area.root, second.entry))
        combined = {*self.labels, second_read, second_target}
        ceiling = frozenset(self.labels)

        def verify_approval(state, clock):
            self.assertTrue(ceiling <= set(state["grants"][actor]))
            self.assertGreater(clock(), 0)
            return nullcontext()

        proof = Mock(side_effect=verify_approval)
        delivered = Mock()
        rights.change(actor, self.labels)
        expected = self.preview()
        compute = reclassify.preview

        def add_during_preview(*args, **kwargs):
            result = compute(*args, **kwargs)
            rights.change(actor, combined)
            return result

        with patch.object(reclassify, "preview", side_effect=add_during_preview):
            with self.assertRaises(ArchiveUnavailable):
                self.preview(allowed_grants=ceiling, pin_delivery=proof, deliver=delivered)
        delivered.assert_not_called()
        proof.assert_not_called()

        # Both entries are legitimate under the legacy Authority projection.
        self.assertEqual({row["current"] for row in self.preview()["files"]},
                         {self.item.path.name, second.entry.path.name})
        with patch.object(reclassify, "_review", wraps=reclassify._review) as review:
            self.assertEqual(self.preview(allowed_grants=ceiling, pin_delivery=proof), expected)
        review.assert_called_once()
        self.assertEqual(review.call_args.args[0], self.item)
        proof.assert_called_once()

        other_destination = frozenset((self.binding.area_grant, self.occurrence, second_target))
        with patch.object(reclassify, "_review", wraps=reclassify._review) as review:
            self.assertEqual(self.preview(allowed_grants=other_destination, pin_delivery=lambda *_: nullcontext()),
                             {"files": []})
        review.assert_not_called()

        with self.assertRaises(ArchiveUnavailable):
            self.preview(allowed_grants=ceiling, deliver=delivered)
        rights.change(actor, combined - {self.target})
        with patch("craft_app.archive_inventory.Catalog", wraps=Catalog) as opened:
            with self.assertRaises(ArchiveUnavailable):
                self.preview(allowed_grants=ceiling, pin_delivery=proof, deliver=delivered)
            opened.assert_not_called()
        proof.assert_called_once()
        delivered.assert_not_called()

    def test_delivery_pin_requires_current_approval_and_remains_held_through_output(self):
        authority = self.owner.rights.store
        self.owner.rights.change(self.owner.actor, self.labels)
        expected = self.preview()
        start = authority.now()
        first = ("first", start, start + 10)
        renewed = ("renewed", start + 4, start + 20)
        instant, current = start, None
        pin = authority.pinned_with_clock
        load = authority.load
        held = None
        events = []

        @contextmanager
        def final_snapshot():
            nonlocal held
            with pin() as (generation, state, _):
                held = state
                try:
                    yield generation, state, lambda: instant
                finally:
                    events.append("authority-release")
                    held = None

        def read():
            self.assertIsNone(held)
            return load()

        def approval_for(entered):
            @contextmanager
            def approval(state, clock):
                self.assertIs(state, held)
                self.assertTrue(set(self.labels) <= set(state["grants"][self.owner.actor]))
                if current is None or current != entered or not current[1] <= clock() < current[2]:
                    raise PermissionError("private approval details")
                events.append("approval-enter")
                try:
                    yield
                finally:
                    self.assertIs(state, held)
                    events.append("approval-release")
            return approval

        def deliver(result):
            self.assertIsNotNone(held)
            self.assertEqual(events[-1], "approval-enter")
            events.append("deliver")
            return result

        compute = reclassify.preview

        def renew_during_preview(*args, **kwargs):
            nonlocal current
            result = compute(*args, **kwargs)
            current = renewed
            return result

        original_authority = load()
        with (patch.object(authority, "pinned_with_clock", final_snapshot),
              patch.object(authority, "load", read)):
            with self.assertRaises(ArchiveUnavailable) as missing:
                self.preview(pin_delivery=approval_for(first), deliver=deliver)
            current, instant = first, first[2]
            with self.assertRaises(ArchiveUnavailable) as expired:
                self.preview(pin_delivery=approval_for(first), deliver=deliver)
            self.assertEqual(str(expired.exception), str(missing.exception))
            self.assertNotIn("private approval details", str(expired.exception))

            instant = start + 5
            with patch.object(reclassify, "preview", side_effect=renew_during_preview):
                with self.assertRaises(ArchiveUnavailable):
                    self.preview(pin_delivery=approval_for(first), deliver=deliver)
            self.assertEqual(events, ["authority-release"] * 3)
            self.assertEqual(self.preview(pin_delivery=approval_for(renewed), deliver=deliver), expected)

        self.assertEqual(events[-4:], ["approval-enter", "deliver", "approval-release", "authority-release"])
        self.assertEqual(authority.load(), original_authority)

    def test_final_session_expiry_cannot_be_suppressed_by_delivery_context(self):
        authority = self.owner.rights.store
        self.owner.rights.change(self.owner.actor, self.labels)
        pin = authority.pinned_with_clock
        instant = authority.now()
        delivered = Mock()

        @contextmanager
        def final_snapshot():
            with pin() as (generation, state, _):
                yield generation, state, lambda: instant

        @contextmanager
        def approval(_state, clock):
            nonlocal instant
            instant = clock() + 28801
            try:
                yield
            except Exception:
                pass

        with (patch.object(authority, "pinned_with_clock", final_snapshot), self.assertRaises(ArchiveUnavailable)):
            self.preview(pin_delivery=approval, deliver=delivered)
        delivered.assert_not_called()

    def test_legacy_lock_is_used_only_when_read_only_api_is_absent(self):
        self.owner.rights.change(self.owner.actor, self.labels)
        with patch.dict(vars(transfer)):
            vars(transfer).pop("_read_only_file_lock", None)
            with patch.object(transfer, "_file_lock", wraps=transfer._file_lock) as legacy:
                self.assertEqual(len(self.preview()["files"]), 1)
                legacy.assert_called_once_with(self.binding.verify(), create=False)

        with (patch.object(transfer, "_read_only_file_lock", create=True,
                           side_effect=transfer.CopyError("Synthetic lock contention")),
              patch.object(transfer, "_file_lock") as legacy, self.assertRaises(ArchiveUnavailable)):
            self.preview()
        legacy.assert_not_called()


    def enable_exceptions(self):
        if not hasattr(Catalog, "enable_manual_exceptions"):
            self.skipTest("Optional Archive manual exception API required")
        self.expected_rows = self.owner.rows()
        with transfer._file_lock(self.binding.verify(), create=False):
            with Catalog(self.owner.area.database, self.owner.area.root, authorize=lambda *_: True) as catalog:
                catalog.enable_manual_exceptions()

    def set_exception_grants(self):
        labels = (*self.labels, *self.owner.grants, self.binding.exception_grant(self.original))
        self.owner.rights.change(self.owner.actor, labels)
        return labels

    @contextmanager
    def pin_batch_proof(self, owner, original):
        self.assertEqual(owner, self.binding.owner)
        self.assertEqual(original, self.original)
        fixture = self.owner
        approval = fixture.approval
        batch = BatchArchive(fixture.adapter._binding(approval.handle).scan, approval.document.source,
                             fixture.area.journal, current_source=lambda: approval.document.source,
                             load_approval=fixture.load_document, authorize=fixture.authorize_document)
        yield BatchExceptionProof(batch, fixture.key, approval.handle, lambda: self.producer_current)

    def confirm(self, selection, operation, *, token=None, deliver=None, confirm_only=False):
        with RequestScope() as scope:
            return self.owner.adapter.confirm_inventory_exception(
                self.owner.token if token is None else token, scope, binding=self.binding, rule=self.rule,
                selection=selection, operation_id=operation, check=lambda: True, pin_batch_proof=self.pin_batch_proof,
                deliver=deliver or (lambda result: result), confirm_only=confirm_only,
            )

    def test_exact_persisted_exception_preserves_the_original_grant_and_transfer(self):
        if not hasattr(Catalog, "enable_manual_exceptions"):
            self.skipTest("Optional Archive manual exception API required")
        labels = self.set_exception_grants()
        self.producer_current = True
        selection = self.binding.exception_selection(self.original, self.rule)
        operation = uuid4().hex
        self.assertNotIn("exceptionSelection", self.preview(exception_actions=True)["files"][0])
        with self.assertRaises(ArchiveUnavailable):
            self.confirm(selection, operation)

        self.enable_exceptions()
        exception = labels[-1]
        rights = self.owner.rights
        rights.group("synthetic-exception", (exception,))
        rights.policy(self.owner.actor, groups=("synthetic-exception",))
        rights.change(self.owner.actor, labels[:-1])
        self.assertNotIn("exceptionSelection", self.preview(exception_actions=True)["files"][0])
        with self.assertRaises(ArchiveUnavailable):
            self.confirm(selection, operation)

        rights.change(self.owner.actor, labels)
        self.assertEqual(self.preview(exception_actions=True)["files"][0]["exceptionSelection"], selection)
        with self.assertRaises(ArchiveUnavailable):
            self.confirm(selection, operation, token=self.owner.reader)
        with self.assertRaises(ArchiveUnavailable):
            self.confirm(selection, operation, confirm_only=True)

        def lost_reply(_):
            raise OSError("Synthetic reply lost after commit")

        with self.assertRaises(ArchiveUnavailable):
            self.confirm(selection, operation, deliver=lost_reply)
        receipt = self.confirm(selection, operation, confirm_only=True)
        self.assertEqual(receipt["operation"], operation)
        self.assertEqual(receipt["status"], "confirmed")
        self.assertRegex(receipt["receipt"], "^[0-9a-f]{32}$")
        self.assertEqual(self.confirm(selection, operation), receipt)
        with self.assertRaises(ArchiveUnavailable):
            self.confirm(selection, uuid4().hex)

        self.assertEqual(self.owner.register(), self.item)
        rights.change(self.owner.actor, (self.binding.area_grant, self.occurrence))
        changed = reclassify.Rule("stricter-rule", by_supplier=False)
        with patch.object(reclassify.Rule, "target", side_effect=AssertionError("Manual entries have no rule target")):
            self.assertEqual(self.preview(rule=changed, exception_actions=True), {"files": [
                {"current": "operator-letter.fixture", "status": "manual"},
            ]})
            self.assertEqual(self.preview(rule=changed), {"files": [
                {"current": "operator-letter.fixture", "status": "manual", "proposed": "operator-letter.fixture"},
            ]})

    def test_final_commit_rechecks_the_exact_transfer_right_and_producer_lease(self):
        self.enable_exceptions()
        labels = self.set_exception_grants()
        self.producer_current = True
        selection = self.preview(exception_actions=True)["files"][0]["exceptionSelection"]
        commit = Catalog.confirm_manual_exception
        rights = self.owner.rights

        def revoke_transfer():
            rights.change(self.owner.actor, tuple(label for label in labels if label != self.owner.grants[1]))

        def revoke_producer():
            self.producer_current = False

        def drop_at_commit(catalog, *args, before_commit, **kwargs):
            def check():
                revoke()
                return before_commit()
            return commit(catalog, *args, before_commit=check, **kwargs)

        for revoke in (revoke_transfer, revoke_producer):
            with self.subTest(revoke=revoke.__name__):
                operation = uuid4().hex
                with patch.object(Catalog, "confirm_manual_exception", drop_at_commit):
                    with self.assertRaises(ArchiveUnavailable):
                        self.confirm(selection, operation)
                self.set_exception_grants()
                self.producer_current = True
                self.assertEqual(self.preview()["files"][0]["status"], "proposed")
                with self.assertRaises(ArchiveUnavailable):
                    self.confirm(selection, operation, confirm_only=True)

    def test_existing_transfer_uses_one_direct_proof_grant_across_fresh_filing_handles(self):
        self.enable_exceptions()
        fixture = self.owner
        rights, actor = fixture.rights, fixture.actor
        operation, original_approval = uuid4().hex, uuid4().hex + uuid4().hex
        stable = self.binding.exception_transfer_grant(
            self.original, operation_id=operation, approval_digest=original_approval)
        allowed = (*self.labels, self.binding.exception_grant(self.original), REGISTER_GRANT)
        selection = self.binding.exception_selection(self.original, self.rule)
        before = fixture.file_evidence()

        def rebind():
            earlier = fixture.approval
            service = ArchiveService(rights.store, self.binding.owner[0], fixture.inbox)
            source = earlier.document.source
            assignment = fixture.adapter._binding(earlier.handle).assignment
            handle, grants = service.bind(assignment, [Page(source.key, page, source.revision, page)
                                                       for page in range(1, source.pages + 1)])
            revision, _ = service.assign(handle, {"letter": (3, 1)}, pending=(2,))
            layout = service._binding(handle).scan._archive_layout()[0]
            document = replace(earlier.document, approval_id=uuid4().hex, layout=layout)
            approval = replace(earlier, handle=handle, document=document, revision=revision,
                               grants=(grants["inspect"], grants["copy"], REGISTER_GRANT))
            return service, approval

        service, approval = rebind()
        token = fixture.token
        approval_current = True

        @contextmanager
        def pin(owner, original):
            self.assertEqual((owner, original), (self.binding.owner, self.original))
            yield ConfirmedBatchExceptionProof(approval.handle, approval.document, approval_digest,
                                               lambda: approval_current)

        def confirm(*, confirm_only=False):
            with RequestScope() as scope:
                return service.confirm_inventory_exception(
                    token, scope, binding=self.binding, rule=self.rule, selection=selection,
                    operation_id=operation, check=lambda: True, pin_batch_proof=pin,
                    deliver=lambda result: result, confirm_only=confirm_only,
                )

        approval_digest = original_approval
        rights.group("inherited-transfer-proof", (stable,))
        rights.policy(actor, groups=("inherited-transfer-proof",))
        rights.change(actor, allowed)
        with self.assertRaises(ArchiveUnavailable):
            confirm()

        rights.policy(actor)
        rights.change(actor, (*allowed, stable))
        approval_digest = uuid4().hex + uuid4().hex
        with self.assertRaises(ArchiveUnavailable):
            confirm()
        approval_digest = original_approval
        write = Catalog.confirm_manual_exception

        def revoke_right():
            rights.change(actor, allowed)

        def withdraw_approval():
            nonlocal approval_current
            approval_current = False

        def withdraw(catalog, *args, before_commit, **kwargs):
            def recheck():
                revoke()
                return before_commit()
            return write(catalog, *args, before_commit=recheck, **kwargs)

        for revoke in (revoke_right, withdraw_approval):
            with patch.object(Catalog, "confirm_manual_exception", withdraw), self.assertRaises(ArchiveUnavailable):
                confirm()
            rights.change(actor, (*allowed, stable))
            approval_current = True
            with self.assertRaises(ArchiveUnavailable):
                confirm(confirm_only=True)

        snapshot = rights.store.load()
        with patch.object(BatchArchive, "store", side_effect=AssertionError("Unexpected transfer")):
            receipt = confirm()
        self.assertEqual(rights.store.load(), snapshot)
        self.assertEqual(receipt["status"], "confirmed")

        previous = approval
        service, approval = rebind()
        token = rights.issue(actor)
        self.assertNotEqual(approval.handle, previous.handle)
        self.assertNotEqual(approval.document.approval_id, previous.document.approval_id)
        self.assertTrue(set(approval.grants[:2]).isdisjoint(rights.session(token)[1]))
        self.assertEqual(confirm(confirm_only=True), receipt)
        with RequestScope() as scope, self.assertRaises(ArchiveUnavailable) as register_error:
            service.register_batch_document(token, approval.document.approval_id, scope, area=fixture.area,
                                            load_approval=lambda *_: approval)
        self.assertEqual(service.diagnostic(register_error.exception.reference).cause, "access")
        # An unauthorized review must fail before using the optional PDF engine.
        with (patch.dict("sys.modules", {"pypdfium2": object()}), RequestScope() as scope,
              self.assertRaises(ArchiveUnavailable) as inspect_error):
            service.review_filing(token, approval.handle, scope)
        self.assertEqual(service.diagnostic(inspect_error.exception.reference).cause, "access")
        self.assertEqual(fixture.file_evidence(), before)
