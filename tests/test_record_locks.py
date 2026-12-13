import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from record_locks import (
    acquire_record_lock,
    check_record_lock,
    ensure_lock_schema,
    get_record_lock,
    release_record_lock,
    release_session_locks,
    renew_record_lock,
)


class RecordLockTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "locks.sqlite3")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_schema_is_idempotent_and_has_expiry_index(self):
        conn = sqlite3.connect(self.db_path)
        ensure_lock_schema(conn)
        ensure_lock_schema(conn)
        names = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index'"
        )}
        conn.close()
        self.assertIn("idx_record_edit_locks_expires_at", names)

    def test_concurrent_contenders_only_one_wins(self):
        barrier = threading.Barrier(2)
        results = []
        errors = []

        def contend(user_id):
            try:
                barrier.wait(timeout=5)
                results.append(acquire_record_lock(
                    self.db_path, "client", 42, f"hash-{user_id}", user_id,
                    now_epoch=100, lease_seconds=60,
                ))
            except Exception as exc:  # surface thread exceptions in the test
                errors.append(exc)

        threads = [threading.Thread(target=contend, args=(uid,)) for uid in ("a", "b")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertEqual(sum(result["acquired"] for result in results), 1)
        self.assertEqual(sum(not result["acquired"] for result in results), 1)

    def test_different_ids_are_independent(self):
        one = acquire_record_lock(self.db_path, "machine", "m1", "s1", "u1", 10)
        two = acquire_record_lock(self.db_path, "machine", "m2", "s2", "u2", 10)
        self.assertTrue(one["acquired"])
        self.assertTrue(two["acquired"])

    def test_idempotence_renewal_and_owner_only_release(self):
        initial = acquire_record_lock(self.db_path, "ticket", 7, "secret-hash", "user", 10, 20)
        again = acquire_record_lock(self.db_path, "ticket", 7, "secret-hash", "user", 12, 30)
        self.assertTrue(initial["acquired"])
        self.assertEqual(again["expires_at"], 42)
        renewed = renew_record_lock(self.db_path, "ticket", 7, "secret-hash", 15, 50)
        self.assertTrue(renewed["renewed"])
        self.assertEqual(renewed["expires_at"], 65)
        self.assertFalse(release_record_lock(self.db_path, "ticket", 7, "other")["released"])
        self.assertTrue(check_record_lock(self.db_path, "ticket", 7, "secret-hash", 16)["owned"])
        self.assertTrue(release_record_lock(self.db_path, "ticket", 7, "secret-hash")["released"])
        self.assertIsNone(get_record_lock(self.db_path, "ticket", 7))

    def test_expired_lock_can_be_taken_over_and_old_owner_is_not_owner(self):
        acquire_record_lock(self.db_path, "access", "a", "oldhash", "olduser", 10, 5)
        takeover = acquire_record_lock(self.db_path, "access", "a", "newhash", "newuser", 15, 30)
        self.assertTrue(takeover["acquired"])
        self.assertFalse(check_record_lock(self.db_path, "access", "a", "oldhash", 16)["owned"])
        self.assertTrue(check_record_lock(self.db_path, "access", "a", "newhash", 16)["owned"])
        self.assertFalse(renew_record_lock(self.db_path, "access", "a", "oldhash", 16)["renewed"])

    def test_release_all_for_session(self):
        acquire_record_lock(self.db_path, "client", 1, "session-hash", "u", 10)
        acquire_record_lock(self.db_path, "machine", 1, "session-hash", "u", 10)
        acquire_record_lock(self.db_path, "client", 2, "another-hash", "v", 10)
        result = release_session_locks(self.db_path, "session-hash")
        self.assertEqual(result["released"], 2)
        self.assertIsNone(get_record_lock(self.db_path, "client", 1))
        self.assertIsNotNone(get_record_lock(self.db_path, "client", 2))

    def test_entity_whitelist_and_session_hash_required(self):
        with self.assertRaises(ValueError):
            acquire_record_lock(self.db_path, "unknown", 1, "h", "u")
        with self.assertRaises(ValueError):
            acquire_record_lock(self.db_path, "client", 1, "", "u")


if __name__ == "__main__":
    unittest.main()
