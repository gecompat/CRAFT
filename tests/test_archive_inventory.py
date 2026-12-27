"""Use real CRAFT grants and a registered synthetic archive for area preview."""

import importlib.util
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from craft_app.archive import ArchiveUnavailable
from craft_shared.request import RequestScope

from test_archive_handoff import Fixture

if importlib.util.find_spec("craft_archive"):
    from craft_app.archive_inventory import CatalogPreviewBinding
    from craft_archive import reclassify, transfer
    from craft_archive.catalog import Catalog, _decode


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
        self.occurrence = self.binding.occurrence_grant(_decode(raw))
        self.target = self.binding.target_grant(target)
        self.labels = self.binding.area_grant, self.occurrence, self.target
        self.before = (self.owner.file_evidence(), self.other.file_evidence(),
                       transfer.inspect_source(self.owner.area.database, authorize=lambda: True))

    def tearDown(self):
        self.assertEqual(self.before, (self.owner.file_evidence(), self.other.file_evidence(),
                                      transfer.inspect_source(self.owner.area.database, authorize=lambda: True)))

    def preview(self, *, token=None, deliver=None):
        with RequestScope() as scope:
            return self.owner.adapter.preview_inventory(
                self.owner.token if token is None else token, scope,
                binding=self.binding, rule=self.rule, deliver=deliver or (lambda result: result),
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
            with self.assertRaises(ArchiveUnavailable):
                self.preview(deliver=delivered.append)
        self.assertEqual(delivered, [])
        self.assertEqual(self.preview(), {"files": []})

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
