import base64
import hashlib
import io
import json
import os
import socket
import sqlite3
import subprocess
import sys
import unittest
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch

from craft_app.file_publication import FileOrder, FilePublications, PublicationConflict
from craft_app.file_targets import FileRoutes, FileStore, FileTarget, FileTargetError, Rule
from craft_app.store import Store


def order(payload, *, name="first", version="v1", predecessor=None, kind="original"):
    return FileOrder(
        name, "synthetic-object", version, predecessor, "archive", "synthetic-source", "source-v1",
        kind, "archive", "scope-a", len(payload), hashlib.sha256(payload).hexdigest(),
    )


def allowed(state, action, request):
    if (
        state.get("blocked") is True
        or request.source_revision != "source-v1" or request.source != "synthetic-source"
        or request.protection_scope != "scope-a"
    ):
        return frozenset()
    return frozenset({"output", "second-output"})


def coordinator(store, root, *, revision="1", kind="local"):
    return FilePublications(
        store, FileRoutes(revision, (FileTarget("output", root, kind=kind, qualified=True),),
                          Rule("default", "output")), allowed,
    )


def exercise_sql_publication(store, root):
    """Opt-in contract check. Provide an empty disposable SQL Store and output root."""
    if store.load() != (0, {}) or any(root.iterdir()):
        raise ValueError("Both SQL Store and output root must be empty")
    payload = b"synthetic SQL publication check\x00"
    publications = coordinator(store, root)
    first = order(payload)
    reserved = publications.reserve(first)
    with unittest.TestCase().assertRaises(PermissionError):
        publications.read_active(first.object_id)
    receipt = publications.publish(first, io.BytesIO(payload))
    if receipt != reserved or publications.publish(first) != receipt:
        raise AssertionError("Reservation, publication and replay differ")
    if coordinator(store, root).read_active(first.object_id) != payload:
        raise AssertionError("The active SQL reference could not be read")
    generation, state = store.load()
    if generation != 2 or state["file_publications"]["active"] != {first.object_id: first.order}:
        raise AssertionError("SQL did not confirm exactly one publication")
    if len(list(root.iterdir())) != 1 or payload.hex() in json.dumps(state):
        raise AssertionError("Unexpected output or payload representation")


class CommitFault:
    def __init__(self, base):
        self.base = base
        self.fail = None

    def load(self):
        return self.base.load()

    def commit(self, generation, state):
        if self.fail == "before":
            raise OSError("synthetic commit failure")
        written = self.base.commit(generation, state)
        if self.fail == "after":
            raise OSError("synthetic lost commit reply")
        return written


class RestartStore:
    """Persist the test Store contract across processes using local SQLite."""

    def __init__(self, path):
        self.path = path

    def initialize(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE state (generation INTEGER, metadata TEXT)")
            db.execute("INSERT INTO state VALUES (0, '{}')")

    def load(self):
        with closing(sqlite3.connect(self.path)) as db:
            generation, metadata = db.execute("SELECT generation, metadata FROM state").fetchone()
        return generation, json.loads(metadata)

    def commit(self, generation, state):
        with closing(sqlite3.connect(self.path)) as db, db:
            updated = db.execute(
                "UPDATE state SET generation = ?, metadata = ? WHERE generation = ?",
                (generation + 1, json.dumps(state), generation),
            )
            if updated.rowcount != 1:
                raise RuntimeError("Stale generation")
        return generation + 1


_RESTART_EXIT = 71
_TCP_PREFIX = 8192
_PREVIOUS = b"synthetic active predecessor"
_PAYLOAD = b"synthetic replacement\x00" * 2048
_NEXT = order(_PAYLOAD, name="next", version="v2", predecessor="first")


def _restart_worker(phase, root, metadata, kind):
    store = RestartStore(metadata)
    files = coordinator(store, Path(root), kind=kind)
    if phase == "reject-replay":
        with unittest.TestCase().assertRaises(FileTargetError):
            files.publish(_NEXT, io.BytesIO(_PAYLOAD))
        assert files.read_active(_NEXT.object_id) == _PREVIOUS
        return
    if phase == "replay":
        receipt = files.publish(_NEXT)
        assert receipt == files.reserve(_NEXT)
        assert files.read_active(_NEXT.object_id) == _PAYLOAD
        return
    if phase == "replay-with-source":
        with unittest.TestCase().assertRaises(FileTargetError):
            files.publish(_NEXT)
        files.publish(_NEXT, io.BytesIO(_PAYLOAD))
        assert files.read_active(_NEXT.object_id) == _PAYLOAD
        return

    files.reserve(_NEXT)
    if phase == "reserved":
        os._exit(_RESTART_EXIT)
    if phase == "streaming":
        class InterruptedSource(io.BytesIO):
            def read(self, size=-1):
                if self.tell():
                    os._exit(_RESTART_EXIT)
                return super().read(min(size, 16 * 1024))

        files.publish(_NEXT, InterruptedSource(_PAYLOAD))
        return
    if phase == "linked":
        link = FileStore._link

        def stop_after_link(adapter, stage, destination, identity):
            link(adapter, stage, destination, identity)
            if destination.suffix == ".version":
                os._exit(_RESTART_EXIT)

        with patch.object(FileStore, "_link", new=stop_after_link):
            files.publish(_NEXT, io.BytesIO(_PAYLOAD))
        return
    if phase == "committed":
        commit = store.commit

        def stop_after_commit(generation, state):
            commit(generation, state)
            os._exit(_RESTART_EXIT)

        with patch.object(store, "commit", new=stop_after_commit):
            files.publish(_NEXT, io.BytesIO(_PAYLOAD))
        return
    raise ValueError("Unknown restart test phase")


def _tcp_source_worker(port, mode):
    payload = _PAYLOAD
    if mode == "interrupted":
        payload = payload[:_TCP_PREFIX]
    elif mode == "corrupt":
        payload = payload[:-1] + bytes([payload[-1] ^ 1])

    with socket.create_connection(("localhost", int(port)), timeout=10) as peer:
        peer.sendall(payload)
        if mode == "interrupted":
            # Stay alive until the publisher has consumed the prefix.
            peer.recv(1)


class FilePublicationRestartTests(unittest.TestCase):
    def _worker(self, phase, root, metadata, kind, expected_exit=0):
        result = subprocess.run(
            [sys.executable, "-B", str(Path(__file__).absolute()), "--restart-worker",
             phase, str(root), str(metadata), kind],
            timeout=30, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, expected_exit, result.stderr)

    def test_interrupted_client_recovers_in_fresh_process(self):
        target = os.environ.get("CRAFT_TEST_PUBLICATION_ROOT")
        kind = "share" if target else "local"
        for phase in ("reserved", "streaming", "linked", "committed"):
            with self.subTest(phase=phase):
                with TemporaryDirectory(prefix="craft-restart-data-", dir=target) as data, \
                        TemporaryDirectory(prefix="craft-restart-metadata-") as metadata:
                    root = Path(data).absolute()
                    store = RestartStore(Path(metadata) / "catalog.sqlite")
                    store.initialize()
                    files = coordinator(store, root, kind=kind)
                    initial = order(_PREVIOUS)
                    files.reserve(initial)
                    files.publish(initial, io.BytesIO(_PREVIOUS))

                    self._worker(phase, root, store.path, kind, _RESTART_EXIT)
                    receipt = files.reserve(_NEXT)
                    destination = root / receipt._filename()
                    prepared = phase in ("linked", "committed")
                    self.assertEqual(destination.exists(), prepared)
                    self.assertEqual(store.load()[0], 4 if phase == "committed" else 3)
                    self.assertEqual(
                        files.read_active(_NEXT.object_id),
                        _PAYLOAD if phase == "committed" else _PREVIOUS,
                    )
                    stages = list(root.glob(".stage-*"))
                    self.assertEqual(len(stages), int(phase in ("streaming", "linked")))
                    if phase == "linked":
                        self.assertTrue(stages[0].samefile(destination))
                    identity = destination.stat() if prepared else None

                    replay = "replay" if prepared else "replay-with-source"
                    self._worker(replay, root, store.path, kind)
                    self._worker("replay", root, store.path, kind)
                    self.assertEqual(store.load()[0], 4)
                    self.assertEqual(files.read_active(_NEXT.object_id), _PAYLOAD)
                    self.assertEqual(len(list(root.glob("*.version"))), 2)
                    self.assertEqual(list(root.glob(".stage-*")), stages)
                    if identity is not None:
                        self.assertTrue(os.path.samestat(destination.stat(), identity))

    def test_restart_rejects_conflicting_file_and_corrupt_payload(self):
        target = os.environ.get("CRAFT_TEST_PUBLICATION_ROOT")
        kind = "share" if target else "local"
        with TemporaryDirectory(prefix="craft-restart-data-", dir=target) as data, \
                TemporaryDirectory(prefix="craft-restart-metadata-") as metadata:
            root = Path(data).absolute()
            store = RestartStore(Path(metadata) / "catalog.sqlite")
            store.initialize()
            files = coordinator(store, root, kind=kind)
            first = order(_PREVIOUS)
            files.reserve(first)
            files.publish(first, io.BytesIO(_PREVIOUS))
            self._worker("reserved", root, store.path, kind, _RESTART_EXIT)
            receipt = files.reserve(_NEXT)
            destination = root / receipt._filename()
            other = coordinator(Store(), root, kind=kind)
            collision = replace(_NEXT, order="other-reservation", predecessor=None)
            other.reserve(collision)
            other.publish(collision, io.BytesIO(_PAYLOAD))

            existing = destination.read_bytes()
            identity = destination.stat()
            self._worker("reject-replay", root, store.path, kind)
            self.assertEqual(destination.read_bytes(), existing)
            self.assertTrue(os.path.samestat(destination.stat(), identity))
            self.assertEqual(store.load()[0], 3)

            destination.unlink()
            self._worker("linked", root, store.path, kind, _RESTART_EXIT)
            existing = destination.read_bytes()
            damaged = existing[:-1] + bytes([existing[-1] ^ 1])
            destination.write_bytes(damaged)
            identity = destination.stat()
            self._worker("reject-replay", root, store.path, kind)
            self.assertEqual(destination.read_bytes(), damaged)
            self.assertTrue(os.path.samestat(destination.stat(), identity))
            self.assertEqual(store.load()[0], 3)
            self.assertEqual(len(list(root.glob("*.version"))), 2)


    def _publish_from_tcp(self, files, mode):
        with socket.socket() as listener:
            listener.bind(("localhost", 0))
            listener.listen(1)
            listener.settimeout(10)
            command = [
                sys.executable, "-B", str(Path(__file__).absolute()), "--tcp-source-worker",
                str(listener.getsockname()[1]), mode,
            ]
            with subprocess.Popen(command) as worker:
                try:
                    peer, _ = listener.accept()
                    with peer:
                        peer.settimeout(10)
                        with peer.makefile("rb") as stream:
                            if mode != "interrupted":
                                receipt = files.publish(_NEXT, stream)
                                self.assertEqual(worker.wait(timeout=10), 0)
                                return receipt

                            class InterruptedSource:
                                started = False

                                def read(source, size):
                                    if not source.started:
                                        source.started = True
                                        return stream.read(min(size, _TCP_PREFIX))
                                    worker.kill()
                                    worker.wait(timeout=10)
                                    return stream.read(size)

                            return files.publish(_NEXT, InterruptedSource())
                finally:
                    if worker.poll() is None:
                        worker.kill()
                        worker.wait(timeout=10)

    def test_interrupted_tcp_source_can_be_retried_without_publishing_bad_data(self):
        with TemporaryDirectory(prefix="craft-tcp-source-") as directory:
            root = Path(directory).absolute() / "files"
            root.mkdir()
            metadata = root.parent / "catalog.sqlite"
            store = RestartStore(metadata)
            store.initialize()
            files = coordinator(store, root)
            initial = order(_PREVIOUS)
            files.reserve(initial)
            files.publish(initial, io.BytesIO(_PREVIOUS))
            receipt = files.reserve(_NEXT)
            pending_state = store.load()
            existing_paths = set(root.iterdir())

            for mode in ("interrupted", "corrupt"):
                with self.subTest(mode=mode):
                    with self.assertRaises(FileTargetError) as rejected:
                        self._publish_from_tcp(files, mode)
                    failure = rejected.exception
                    if mode == "interrupted":
                        # A terminated peer may produce either EOF or a connection reset.
                        self.assertTrue(
                            str(failure) == "The version length differs from the request"
                            or isinstance(failure.__cause__, ConnectionResetError),
                            str(failure),
                        )
                    else:
                        self.assertEqual(str(failure), "The version integrity differs from the request")
                    self.assertEqual(store.load(), pending_state)
                    self.assertEqual(files.read_active(initial.object_id), _PREVIOUS)
                    self.assertEqual(set(root.iterdir()), existing_paths)

            retry = coordinator(RestartStore(metadata), root)
            self.assertEqual(self._publish_from_tcp(retry, "valid"), receipt)
            self.assertEqual(retry.read_active(_NEXT.object_id), _PAYLOAD)
            self.assertEqual(retry.publish(_NEXT), receipt)
            self.assertEqual(store.load()[0], pending_state[0] + 1)
            self.assertEqual(set(root.iterdir()) - existing_paths, {root / receipt._filename()})


class FilePublicationTests(unittest.TestCase):
    def setUp(self):
        target = os.environ.get("CRAFT_TEST_PUBLICATION_ROOT")
        temporary = TemporaryDirectory(prefix="craft-file-publication-", dir=target)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).absolute()
        self.kind = "share" if target else "local"
        self.store = Store()
        self.files = coordinator(self.store, self.root, kind=self.kind)
        self.payload = b"synthetic binary publication\x00 / test"
        self.first = order(self.payload)

    def test_store_contract_used_by_optional_sql_check(self):
        exercise_sql_publication(self.store, self.root)

    def test_reservation_precedes_payload_and_confirmed_receipt(self):
        with self.assertRaises(PublicationConflict):
            self.files.publish(self.first, io.BytesIO(self.payload))
        receipt = self.files.reserve(self.first)
        self.assertEqual(self.files.reserve(self.first), receipt)
        with self.assertRaises(PermissionError):
            self.files.read_active(self.first.object_id)
        self.assertEqual(list(self.root.iterdir()), [])
        with self.assertRaises(PublicationConflict):
            self.files.reserve(replace(self.first, version="new"))
        with self.assertRaises(PublicationConflict):
            self.files.reserve(replace(self.first, order="another"))
        self.assertEqual(self.files.publish(self.first, io.BytesIO(self.payload)), receipt)
        self.assertEqual(self.files.publish(self.first), receipt)
        self.assertEqual(self.files.read_active(self.first.object_id), self.payload)
        with self.assertRaises(FileTargetError):
            self.files.publish(self.first, io.BytesIO(self.payload + b"x"))
        self.assertEqual(self.store.load()[0], 2)

    def test_reconciles_file_and_sql_confirmation_losses(self):
        pending = CommitFault(self.store)
        files = coordinator(pending, self.root, kind=self.kind)
        files.reserve(self.first)
        pending.fail = "before"
        with self.assertRaises(OSError):
            files.publish(self.first, io.BytesIO(self.payload))
        with self.assertRaises(PermissionError):
            files.read_active(self.first.object_id)
        [prepared] = self.root.iterdir()
        identity = prepared.stat().st_ino
        pending.fail = "after"
        with self.assertRaises(OSError):
            files.publish(self.first)
        self.assertEqual(files.read_active(self.first.object_id), self.payload)
        pending.fail = None
        files.publish(self.first)
        self.assertEqual(prepared.stat().st_ino, identity)
        self.assertEqual(self.store.load()[0], 2)

    def test_unknown_filesystem_reply_is_verified_before_publication(self):
        self.files.reserve(self.first)
        link = os.link

        def uncertain(source, target):
            link(source, target)
            if str(target).endswith(".version"):
                raise OSError("synthetic lost filesystem confirmation")

        with patch("craft_app.file_targets.os.link", side_effect=uncertain):
            with self.assertRaises(FileTargetError):
                self.files.publish(self.first, io.BytesIO(self.payload))
        with self.assertRaises(PermissionError):
            self.files.read_active(self.first.object_id)
        receipt = self.files.publish(self.first)
        self.assertEqual(self.files.read_active(receipt.file.object_id), self.payload)

    def test_parallel_competing_predecessors_only_switch_once(self):
        self.files.reserve(self.first)
        self.files.publish(self.first, io.BytesIO(self.payload))
        candidates = [
            order(self.payload, name=f"next-{index}", version=f"v{index}",
                  predecessor=self.first.order) for index in (2, 3)
        ]
        for item in candidates:
            self.files.reserve(item)
        barrier = Barrier(2, timeout=10)
        prepare = FileStore.prepare

        def staged(store, *args):
            receipt = prepare(store, *args)
            self.assertEqual(self.files.read_active(self.first.object_id), self.payload)
            barrier.wait()
            return receipt

        def publish(candidate):
            try:
                return self.files.publish(candidate, io.BytesIO(self.payload))
            except PublicationConflict:
                return None

        with patch("craft_app.file_targets.FileStore.prepare", new=staged):
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(publish, candidates))
        self.assertEqual(sum(result is not None for result in results), 1)
        self.assertEqual(self.store.load()[0], 5)
        with self.assertRaises(PublicationConflict):
            self.files.publish(self.first)
        self.assertFalse(list(self.root.glob(".stage-*")))

    def test_parallel_replay_same_order_uses_one_activation(self):
        self.files.reserve(self.first)
        ready = Barrier(2, timeout=10)
        prepare = FileStore.prepare

        def staged(store, *args):
            receipt = prepare(store, *args)
            ready.wait()
            return receipt

        def publish(_):
            return self.files.publish(self.first, io.BytesIO(self.payload))

        with patch("craft_app.file_targets.FileStore.prepare", new=staged):
            with ThreadPoolExecutor(max_workers=2) as pool:
                receipts = list(pool.map(publish, range(2)))
        self.assertEqual(receipts[0], receipts[1])
        self.assertEqual(self.store.load()[0], 2)
        self.assertEqual(len(list(self.root.iterdir())), 1)

    def test_new_revision_can_keep_source_but_may_not_replace_another_scope(self):
        files = FilePublications(self.store, self.files.routes, lambda *_: frozenset({"output"}))
        files.reserve(self.first)
        files.publish(self.first, io.BytesIO(self.payload))
        second = order(self.payload, name="second", version="v2", predecessor=self.first.order)
        for changed in (
            replace(second, source="another"),
            replace(second, protection_scope="scope-b"),
        ):
            with self.assertRaises(PublicationConflict):
                files.reserve(changed)
        next_revision = replace(second, source_revision="source-v2")
        files.reserve(next_revision)
        files.publish(next_revision, io.BytesIO(self.payload))
        self.assertEqual(files.read_active(self.first.object_id), self.payload)

    def test_rights_and_source_revision_checked_before_bytes_and_activation(self):
        for candidate in (
            replace(self.first, source="another"),
            replace(self.first, source_revision="older"),
            replace(self.first, protection_scope="scope-b"),
        ):
            with self.assertRaises(PermissionError):
                self.files.reserve(candidate)
        self.assertEqual(self.store.load(), (0, {}))
        self.files.reserve(self.first)
        metadata = self.store

        class Revoke(io.BytesIO):
            def read(self, size=-1):
                generation, state = metadata.load()
                if not state.get("blocked"):
                    state["blocked"] = True
                    metadata.commit(generation, state)
                return super().read(size)

        with self.assertRaises(PermissionError):
            self.files.publish(self.first, Revoke(self.payload))
        with self.assertRaises(PermissionError):
            self.files.publish(self.first)
        with self.assertRaises(PermissionError):
            self.files.read_active(self.first.object_id)

    def test_incomplete_corrupt_and_unavailable_versions_leave_active_reference(self):
        self.files.reserve(self.first)
        self.files.publish(self.first, io.BytesIO(self.payload))
        second = order(self.payload, name="second", version="v2", predecessor=self.first.order)
        self.files.reserve(second)
        with self.assertRaises(FileTargetError):
            self.files.publish(second, io.BytesIO(self.payload[:6]))
        self.assertEqual(len(list(self.root.iterdir())), 1)
        self.assertEqual(self.files.read_active(self.first.object_id), self.payload)
        [active] = self.root.iterdir()
        data = active.read_bytes()
        active.write_bytes(data[:-1] + b"X")
        with self.assertRaises(FileTargetError):
            self.files.read_active(self.first.object_id)
        active.unlink()
        with self.assertRaises(FileTargetError):
            self.files.publish(self.first, io.BytesIO(self.payload))
        self.assertEqual(self.store.load()[1]["file_publications"]["active"], {
            self.first.object_id: self.first.order,
        })

    def test_recovery_requires_current_manifest_and_every_published_version(self):
        self.files.reserve(self.first)
        self.files.publish(self.first, io.BytesIO(self.payload))
        manifest, digest = self.files.recovery_manifest()
        restored = Store()
        publications = coordinator(restored, self.root, revision="2", kind=self.kind)
        with self.assertRaises(PermissionError):
            publications.recover(manifest, expected_digest="0" * 64)
        [file] = self.root.iterdir()
        content = file.read_bytes()
        file.unlink()
        with self.assertRaises(FileTargetError):
            publications.recover(manifest, expected_digest=digest)
        self.assertEqual(restored.load(), (0, {}))
        file.write_bytes(content)
        self.assertEqual(publications.recover(manifest, expected_digest=digest), 1)
        self.assertEqual(publications.recover(manifest, expected_digest=digest), 1)
        self.assertEqual(publications.read_active(self.first.object_id, rebuild=True), self.payload)
        state = restored.load()[1]
        state["blocked"] = True
        restored.commit(1, state)
        with self.assertRaises(PermissionError):
            publications.read_active(self.first.object_id, rebuild=True)
        with self.assertRaises(PermissionError):
            publications.recover(manifest, expected_digest=digest)

    def test_route_change_only_applies_to_new_reservations(self):
        second_root = self.root / "other"
        second_root.mkdir()
        original = self.files.reserve(self.first)
        new_target = FileTarget("second-output", second_root, kind=self.kind, qualified=True)
        old_target = self.files.routes.target("output")
        routes = FileRoutes("2", (new_target, old_target), Rule("new-rule", new_target.id))
        files = FilePublications(self.store, routes, allowed)
        self.assertEqual(files.publish(self.first, io.BytesIO(self.payload)), original)
        self.assertEqual(files.read_active(self.first.object_id), self.payload)
        second = order(self.payload, name="second", version="v2", predecessor=self.first.order)
        selected = files.reserve(second)
        self.assertEqual((selected.target, selected.rule, selected.revision), ("second-output", "new-rule", "2"))
        self.assertEqual(files.publish(second, io.BytesIO(self.payload)), selected)
        self.assertEqual(len(list(second_root.iterdir())), 1)
        self.assertEqual(len(list(self.root.glob("*.version"))), 1)

    def test_copy_variants_stay_out_of_metadata(self):
        payloads = (
            self.payload, self.payload[:15], base64.b64encode(self.payload), zlib.compress(self.payload),
        )
        predecessor = None
        for index, content in enumerate(payloads):
            item = order(content, name=f"job-{index}", version=f"v{index}", predecessor=predecessor,
                         kind="fragment" if index == 1 else "original")
            self.files.reserve(item)
            self.files.publish(item, io.BytesIO(content))
            self.assertEqual(self.files.read_active(item.object_id), content)
            predecessor = item.order
        metadata = json.dumps(self.store.load()[1], ensure_ascii=True).encode("ascii")
        manifest = json.dumps(self.files.recovery_manifest()[0], ensure_ascii=True).encode("ascii")
        for content in payloads:
            for representation in (content, base64.b64encode(content), content.hex().encode("ascii")):
                self.assertNotIn(representation, metadata)
                self.assertNotIn(representation, manifest)
        self.assertEqual(len(list(self.root.glob("*.version"))), len(payloads))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--restart-worker"]:
        _restart_worker(*sys.argv[2:])
    elif sys.argv[1:2] == ["--tcp-source-worker"]:
        _tcp_source_worker(*sys.argv[2:])
    else:
        unittest.main()
