import hashlib
import io
import os
import subprocess
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from craft_app.file_targets import (
    FileRequest,
    FileRoutes,
    FileStore,
    FileTarget,
    FileTargetError,
    FileVersion,
    Rule,
    SizeRoute,
)


class FileTargetTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="craft-file-targets-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.local = self._target("local")
        self.share = self._target("share", kind="share")
        self.route = FileRoutes("1", (self.local, self.share), Rule("default", "local"))
        self.content = b"synthetic file\x00"
        self.version = self._version("batch", self.content)

    def _target(self, target_id, **kwargs):
        path = self.root / target_id
        path.mkdir()
        return FileTarget(target_id, path, qualified=True, **kwargs)

    def _version(self, order, content, version="v1"):
        return FileVersion(order, "object", version, hashlib.sha256(content).hexdigest())

    def _request(
        self, *, module="archive", source="incoming", kind="original", size=15,
        allowed=frozenset({"local", "share"}),
    ):
        return FileRequest(module, source, kind, size, allowed)

    def _selection(self, route=None, **kwargs):
        return (route or self.route).select(self._request(**kwargs))

    def test_inheritance_size_boundaries_and_actual_target(self):
        routes = FileRoutes(
            "2", (self.local, self.share), Rule("default", "local"), (
                Rule("archives", "share", module="archive"),
                Rule("scans", "local", module="archive", source="incoming", data_kind="original",
                     sizes=(SizeRoute(15, None, "share"),)),
            ),
        )
        self.assertEqual(self._selection(routes, module="search").target, self.local)
        self.assertEqual(self._selection(routes, source="other").rule, "archives")
        self.assertEqual(self._selection(routes, kind="derived").rule, "archives")
        self.assertEqual(self._selection(routes, size=14).target, self.local)
        self.assertEqual(self._selection(routes, size=16).target, self.share)
        selected = self._selection(routes, size=15)
        self.assertEqual((selected.rule, selected.revision), ("scans", "2"))
        self.assertEqual(selected.size_route, SizeRoute(15, None, "share"))
        storage = FileStore(self.share)
        receipt = storage.prepare(selected, self.version, io.BytesIO(self.content))
        self.assertEqual(storage.read(receipt), self.content)
        self.assertEqual(len(list(self.share.root.iterdir())), 1)
        self.assertEqual(list(self.local.root.iterdir()), [])
        with self.assertRaises(FileTargetError):
            self._selection(routes, size=None)
        with self.assertRaises(FileTargetError):
            self._selection(routes, allowed=frozenset({"local"}))

    def test_conflicts_and_incompatible_targets_are_blocked(self):
        routes = FileRoutes(
            "2", (self.local, self.share), Rule("default", "local"), (
                Rule("module", "share", module="archive"),
                Rule("source", "local", source="incoming"),
            ),
        )
        with self.assertRaisesRegex(FileTargetError, "Conflicting"):
            self._selection(routes)
        with self.assertRaisesRegex(FileTargetError, "Overlapping"):
            FileRoutes("2", (self.local,), Rule("default", "local", sizes=(
                SizeRoute(0, 10, "local"), SizeRoute(9, None, "local"),
            )))
        with self.assertRaises(FileTargetError):
            FileRoutes("2", (FileTarget("sql", self.local.root, kind="filestream"),), Rule("sql", "sql"))
        unqualified = FileTarget("unqualified", self.local.root, kind="share")
        routes = FileRoutes("2", (unqualified,), Rule("unqualified", "unqualified"))
        with self.assertRaises(FileTargetError):
            self._selection(routes, allowed=frozenset({"unqualified"}))
        self.assertEqual(list(self.local.root.iterdir()), [])

    def test_malformed_allowed_targets_never_grant_access(self):
        store = FileStore(self.local)
        selected = self._selection()
        for malformed in ("local-suffix", ["local"], {"local"}, frozenset({"local", ""})):
            with self.subTest(malformed=malformed):
                with self.assertRaises(FileTargetError):
                    self._selection(allowed=malformed)
                invalid = replace(selected, request=replace(selected.request, allowed_targets=malformed))
                with self.assertRaises(FileTargetError):
                    store.prepare(invalid, self.version, io.BytesIO(self.content))
        self.assertEqual(list(self.local.root.iterdir()), [])

    def test_route_changes_leave_existing_version_in_place(self):
        store = FileStore(self.local)
        receipt = store.prepare(self._selection(), self.version, io.BytesIO(self.content))
        new_routes = FileRoutes("2", (self.local, self.share), Rule("default", "share"))
        self.assertEqual(self._selection(new_routes).target, self.share)
        self.assertEqual(store.read(receipt), self.content)
        with self.assertRaises(FileTargetError):
            FileStore(self.share).read(receipt)
        self.assertEqual(list(self.share.root.iterdir()), [])

    def test_prepared_versions_are_verified_and_cannot_be_replaced(self):
        store = FileStore(self.local)
        selected = self._selection()
        receipt = store.prepare(selected, self.version, io.BytesIO(self.content))
        self.assertEqual(store.prepare(selected, self.version, io.BytesIO(self.content)), receipt)
        with self.assertRaises(FileTargetError):
            store.prepare(selected, self.version, io.BytesIO(b"wrong"))
        other = self._version("another-order", self.content)
        with self.assertRaisesRegex(FileTargetError, "different request"):
            store.prepare(selected, other, io.BytesIO(self.content))
        self.assertEqual(store.read(receipt), self.content)
        [file] = self.local.root.iterdir()
        data = file.read_bytes()
        file.write_bytes(data[:-1] + b"Z")
        with self.assertRaisesRegex(FileTargetError, "integrity"):
            store.read(receipt)
        with self.assertRaisesRegex(FileTargetError, "integrity"):
            store.prepare(selected, self.version, io.BytesIO(self.content))
        self.assertEqual(file.read_bytes(), data[:-1] + b"Z")

    def test_invalid_length_or_checksum_never_creates_a_version(self):
        store = FileStore(self.local)
        selected = self._selection()
        for bad in (b"", self.content + b"Z", b"x" * len(self.content)):
            with self.subTest(bad=bad), self.assertRaises(FileTargetError):
                store.prepare(selected, self.version, io.BytesIO(bad))
            self.assertEqual(list(self.local.root.iterdir()), [])

    def test_version_paths_use_only_derived_names(self):
        outside = self.root / "outside"
        version = FileVersion("synthetic", "../../outside", "d:/con", self.version.sha256)
        store = FileStore(self.local)
        receipt = store.prepare(self._selection(), version, io.BytesIO(self.content))
        self.assertEqual(store.read(receipt), self.content)
        self.assertFalse(outside.exists())
        [file] = self.local.root.iterdir()
        self.assertRegex(file.name, r"^[0-9a-f]{64}\.version$")

    def test_staging_and_failed_link_do_not_leave_artifacts(self):
        store = FileStore(self.local)

        class Broken(io.BytesIO):
            def read(self, size=-1):
                raise OSError("synthetic write interruption")

        with self.assertRaises(FileTargetError):
            store.prepare(self._selection(), self.version, Broken())
        self.assertEqual(list(self.local.root.iterdir()), [])
        with patch("craft_app.file_targets.os.link", side_effect=OSError("unsupported")):
            with self.assertRaises(FileTargetError):
                store.prepare(self._selection(), self.version, io.BytesIO(self.content))
        self.assertEqual(list(self.local.root.iterdir()), [])
        real_link = os.link

        def lost_probe_reply(source, target):
            real_link(source, target)
            raise OSError("synthetic lost capability probe confirmation")

        with patch("craft_app.file_targets.os.link", side_effect=lost_probe_reply):
            with self.assertRaises(FileTargetError):
                store.prepare(self._selection(), self.version, io.BytesIO(self.content))
        self.assertEqual(list(self.local.root.iterdir()), [])

    def test_uncertain_publication_can_be_reconciled_without_replacement(self):
        store = FileStore(self.local)
        real_link = os.link

        def lost_reply(source, target):
            real_link(source, target)
            if str(target).endswith(".version"):
                raise OSError("synthetic lost confirmation")

        with patch("craft_app.file_targets.os.link", side_effect=lost_reply):
            with self.assertRaises(FileTargetError):
                store.prepare(self._selection(), self.version, io.BytesIO(self.content))
        [file] = self.local.root.iterdir()
        original_identity = file.stat().st_ino
        receipt = store.prepare(self._selection(), self.version, io.BytesIO(self.content))
        self.assertEqual(store.read(receipt), self.content)
        self.assertEqual(file.stat().st_ino, original_identity)

    def test_parallel_replay_and_conflicting_orders(self):
        store = FileStore(self.local)
        for version_no, jobs in (
            ("v1", ("batch", "batch")),
            ("v2", ("batch", "different")),
        ):
            barrier = threading.Barrier(2)

            class Together(io.BytesIO):
                def read(self, size=-1):
                    if self.tell() == 0:
                        barrier.wait(timeout=10)
                    return super().read(size)

            def write(order):
                try:
                    return store.prepare(
                        self._selection(), self._version(order, self.content, version_no),
                        Together(self.content),
                    )
                except FileTargetError as exc:
                    return exc

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(write, jobs))
            good = [item for item in results if not isinstance(item, FileTargetError)]
            self.assertEqual(len(good), len(jobs) if version_no == "v1" else 1)
            self.assertEqual(store.read(good[0]), self.content)
            if version_no == "v1":
                self.assertEqual(good[0], good[1])
        self.assertEqual(len(list(self.local.root.glob("*.version"))), 2)
        self.assertFalse(list(self.local.root.glob(".stage-*")))

    def test_root_replacement_is_rejected(self):
        store = FileStore(self.local)
        self.local.root.rename(self.root / "original")
        self.local.root.mkdir()
        with self.assertRaisesRegex(FileTargetError, "identity changed"):
            store.prepare(self._selection(), self.version, io.BytesIO(self.content))
        self.assertEqual(list(self.local.root.iterdir()), [])

    @unittest.skipUnless(os.name == "nt", "Windows junctions require Windows")
    def test_windows_junction_in_root_parent_is_rejected(self):
        target = self.root / "local" / "child"
        target.mkdir()
        (target / "source").write_bytes(self.content)
        subprocess.run(
            ["cmd.exe", "/d", "/c", "mklink", "/J", "junction", "local"],
            cwd=self.root, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        with self.assertRaisesRegex(FileTargetError, "redirection"):
            FileStore(FileTarget("output", self.root / "junction" / "child", qualified=True))
        self.assertEqual((target / "source").read_bytes(), self.content)

    def test_read_during_staging_still_visits_only_existing_version(self):
        store = FileStore(self.local)
        selected = self._selection()
        old = store.prepare(selected, self.version, io.BytesIO(self.content))
        new_version = self._version("batch-2", self.content, version="v2")
        case = self

        class InspectDuringCopy(io.BytesIO):
            def read(self, size=-1):
                case.assertEqual(list(case.local.root.glob("*.version")), [
                    case.local.root / old._filename(),
                ])
                case.assertEqual(store.read(old), case.content)
                return super().read(size)

        new = store.prepare(selected, new_version, InspectDuringCopy(self.content))
        self.assertEqual(store.read(new), self.content)

    def test_root_and_version_symlinks_are_rejected(self):
        store = FileStore(self.local)
        receipt = store.prepare(self._selection(), self.version, io.BytesIO(self.content))
        [version] = self.local.root.iterdir()
        external = version.rename(self.root / "external")
        alias = self.root / "root-alias"
        try:
            alias.symlink_to(self.local.root, target_is_directory=True)
            version.symlink_to(external)
        except (NotImplementedError, OSError) as exc:
            self.skipTest(f"Creating symlinks is unavailable ({type(exc).__name__})")
        with self.assertRaisesRegex(FileTargetError, "redirection"):
            FileStore(FileTarget("alias", alias, qualified=True))
        with self.assertRaisesRegex(FileTargetError, "regular file"):
            store.read(receipt)
        with self.assertRaisesRegex(FileTargetError, "regular file"):
            store.prepare(self._selection(), self.version, io.BytesIO(self.content))
        self.assertTrue(external.exists())


if __name__ == "__main__":
    unittest.main()
