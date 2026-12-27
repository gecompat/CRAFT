"""Synthetic metadata tests using memory and isolated temporary directories."""

import json
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import MagicMock, patch

from craft_app.sql_search import SQL_NOW
from craft_app.store import (
    CommitNotApplied, CommitOutcomeUnknown, CommitWindowClosed, StaleGeneration, Store,
    dump_snapshot, read_snapshot,
)


class StoreTests(unittest.TestCase):
    def test_isolated_generations_and_stale_writes(self):
        store = Store()
        self.assertEqual(store.load(), (0, {}))
        first = {"items": [{"label": "sample"}]}
        self.assertEqual(store.commit(0, first), 1)
        first["items"].clear()
        version, copy = store.load()
        copy["items"].append({})
        with self.assertRaises(StaleGeneration):
            store.commit(0, copy)
        self.assertEqual(store.load(), (1, {"items": [{"label": "sample"}]}))
        self.assertEqual(store.commit(version, copy), 2)
        self.assertEqual(store.load(), (2, copy))

    def test_concurrent_commit_has_one_winner(self):
        store = Store()
        ready = Barrier(4, timeout=5)

        def writer(index):
            version, state = store.load()
            ready.wait()
            state["winner"] = index
            try:
                store.commit(version, state)
            except RuntimeError:
                return None
            return index

        with ThreadPoolExecutor(4) as pool:
            outcomes = list(pool.map(writer, range(4)))
        winners = [value for value in outcomes if value is not None]
        self.assertEqual(len(winners), 1)
        self.assertEqual(store.load(), (1, {"winner": winners[0]}))

    def test_invalid_metadata_does_not_change_version(self):
        store = Store()
        for version in (-1, True, 2**63):
            with self.assertRaises(ValueError):
                store.commit(version, {})
        with self.assertRaises(TypeError):
            store.commit(0, [])
        with self.assertRaises(ValueError):
            store.commit(0, {"invalid": float("nan")})
        with self.assertRaises(ValueError):
            store.commit(0, {"oversize": "x" * (20 * 1024 * 1024)})
        self.assertEqual(store.load(), (0, {}))


class TimedSqlCommitTests(unittest.TestCase):
    """Verify the SQL statement and transaction path without a live server."""

    def setUp(self):
        self.connection = MagicMock()
        self.cursor = self.connection.cursor.return_value.__enter__.return_value
        self.cursor.fetchone.return_value = ("test-db", "test-store")
        self.store = Store(lambda: self.connection)
        self.connection.reset_mock()

    def test_sql_uses_the_server_clock_in_the_update_after_locking_the_generation(self):
        for returned_generation in ((8,), None):
            with self.subTest(update_result=returned_generation):
                self.connection.reset_mock()
                self.cursor.fetchone.side_effect = [(7,), returned_generation]
                with patch.object(self.store, "now", side_effect=AssertionError("Unexpected clock query")):
                    if returned_generation is None:
                        with self.assertRaises(CommitWindowClosed):
                            self.store.commit(7, {"grants": {}}, valid_during=(110.0, 120.0))
                        self.connection.rollback.assert_called_once_with()
                        self.connection.commit.assert_not_called()
                    else:
                        self.assertEqual(self.store.commit(7, {"grants": {}}, valid_during=(110.0, 120.0)), 8)
                        self.connection.commit.assert_called_once_with()
                        self.connection.rollback.assert_not_called()

                lock, update = self.cursor.execute.call_args_list
                self.assertIn("SELECT generation FROM dbo.craft_metadata WITH (XLOCK, HOLDLOCK)", lock.args[0])
                statement, parameters = update.args
                self.assertIn("UPDATE dbo.craft_metadata", statement)
                self.assertIn("WHERE singleton = 1 AND generation = %s AND " + SQL_NOW + " BETWEEN ",
                              " ".join(statement.split()))
                _, generation, lower, upper = parameters
                self.assertEqual(generation, 7)
                self.assertEqual(float(lower), 110.0)
                self.assertLess(float(upper), 120.0)
                self.assertGreater(float(upper), 119.9999999999999)
                self.connection.close.assert_called_once_with()

    def test_stale_generation_under_the_sql_lock_prevents_any_update(self):
        self.cursor.fetchone.side_effect = [(8,)]
        with self.assertRaisesRegex(StaleGeneration, "Stale generation"):
            self.store.commit(7, {"grants": {}}, valid_during=(110.0, 120.0))
        self.cursor.execute.assert_called_once()
        self.assertIn("SELECT generation", self.cursor.execute.call_args.args[0])
        self.connection.commit.assert_not_called()
        self.connection.rollback.assert_called_once_with()

    def test_failed_sql_update_rolls_back_without_attempting_commit(self):
        self.cursor.fetchone.side_effect = [(7,)]
        self.cursor.execute.side_effect = [None, RuntimeError("Synthetic update failure")]
        with self.assertRaises(CommitNotApplied):
            self.store.commit(7, {"grants": {}}, valid_during=(110.0, 120.0))
        self.connection.commit.assert_not_called()
        self.connection.rollback.assert_called_once_with()
        self.connection.close.assert_called_once_with()

    def test_commit_reply_failure_remains_unknown_after_rollback(self):
        self.cursor.fetchone.side_effect = [(7,), (8,)]
        self.connection.commit.side_effect = RuntimeError("Synthetic lost reply")
        with self.assertRaises(CommitOutcomeUnknown):
            self.store.commit(7, {"grants": {}}, valid_during=(110.0, 120.0))
        self.connection.commit.assert_called_once_with()
        self.connection.rollback.assert_called_once_with()
        self.connection.close.assert_called_once_with()


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix="craft-snapshot-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name) / "snapshot"
        self.key = os.urandom(32)
        self.state = {"opaque": "synthetic-label-\u00e4-\U0001f04f", "number": 0}
        self.manifest = self.directory / "manifest.json"
        self.part = self.directory / "part-0001.bin"

    def test_roundtrip_and_new_nonce_for_each_export(self):
        dump_snapshot(self.directory, self.state, self.key)
        self.assertEqual(read_snapshot(self.directory, self.key), self.state)
        for file in self.directory.iterdir():
            self.assertNotIn(b"synthetic-label", file.read_bytes())
            self.assertNotIn(self.key, file.read_bytes())
        other = self.directory.parent / "other"
        other.mkdir()
        dump_snapshot(other, self.state, self.key)
        self.assertNotEqual(self.part.read_bytes(), (other / self.part.name).read_bytes())
        self.assertNotEqual(self.manifest.read_bytes(), (other / self.manifest.name).read_bytes())
        with self.assertRaises(FileExistsError):
            dump_snapshot(self.directory, {}, self.key)
        self.assertEqual(read_snapshot(self.directory, self.key), self.state)

    def test_authentication_and_manifest_corruption(self):
        dump_snapshot(self.directory, self.state, self.key)
        with self.assertRaises(ValueError):
            read_snapshot(self.directory, os.urandom(32))
        original = self.part.read_bytes()
        self.part.write_bytes(bytes([original[0] ^ 1]) + original[1:])
        with self.assertRaisesRegex(ValueError, "authentication"):
            read_snapshot(self.directory, self.key)
        self.part.write_bytes(original)
        self.manifest.write_bytes(self.manifest.read_bytes() + b" ")
        with self.assertRaises(ValueError):
            read_snapshot(self.directory, self.key)

    def test_swapped_equal_length_parts_and_missing_part(self):
        state = {"synthetic": "a" * (2 * 1024 * 1024)}
        dump_snapshot(self.directory, state, self.key)
        self.assertEqual(read_snapshot(self.directory, self.key), state)
        second = self.directory / "part-0002.bin"
        first_data, second_data = self.part.read_bytes(), second.read_bytes()
        self.assertEqual(len(first_data), len(second_data))
        self.part.write_bytes(second_data)
        second.write_bytes(first_data)
        with self.assertRaisesRegex(ValueError, "authentication"):
            read_snapshot(self.directory, self.key)
        second.unlink()
        with self.assertRaises(ValueError):
            read_snapshot(self.directory, self.key)

    def test_manifest_paths_are_rejected_before_part_access(self):
        dump_snapshot(self.directory, self.state, self.key)
        original = json.loads(self.manifest.read_bytes())
        self.part.unlink()
        for path in ("../outside", r"..\outside", "/absolute", "part-0001.bin:stream"):
            original["parts"] = [path]
            self.manifest.write_text(json.dumps(original, separators=(",", ":"), sort_keys=True),
                                     encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Unexpected snapshot manifest"):
                read_snapshot(self.directory, self.key)

    def test_unexpected_and_hard_linked_files_are_rejected(self):
        dump_snapshot(self.directory, self.state, self.key)
        extra = self.directory / "extra"
        extra.write_bytes(b"sample")
        with self.assertRaises(ValueError):
            read_snapshot(self.directory, self.key)
        extra.unlink()
        link = self.directory.parent / "outside"
        link.hardlink_to(self.part)
        with self.assertRaises(ValueError):
            read_snapshot(self.directory, self.key)

    def test_invalid_key_leaves_no_directory(self):
        with self.assertRaises(ValueError):
            dump_snapshot(self.directory, self.state, b"invalid")
        self.assertFalse(self.directory.exists())
