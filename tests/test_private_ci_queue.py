import concurrent.futures
import importlib.util
import os
import pathlib
import sqlite3
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("private_ci_queue", ROOT / "host/private-ci-queue.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class QueueContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = pathlib.Path(self.tmp.name) / "queue.sqlite"
        self.now = 1000
        self.queue = module.Queue(self.path, clock=lambda: self.now)

    def test_fifo_idempotence_and_shared_capacity(self):
        a = self.queue.enqueue("gapforge-canary-v1")
        self.assertEqual(self.queue.enqueue("gapforge-canary-v1")["id"], a["id"])
        b = self.queue.enqueue("chess-frontend-v1", "a" * 40)
        self.assertEqual(self.queue.claim()["id"], a["id"])
        self.assertIsNone(self.queue.claim())
        active = self.queue.status()["active"]
        self.assertEqual(active["executor"], "nullforgeops/gapforge")
        self.queue.report(a["id"], active["lease"], "success")
        self.assertIsNone(self.queue.claim())
        with self.assertRaises(ValueError):
            self.queue.release(a["id"], active["lease"])
        self.queue.release(a["id"], active["lease"], guest_destroyed=True)
        self.assertEqual(self.queue.claim()["id"], b["id"])

    def test_timeout_and_restart_keep_slot_quarantined(self):
        self.queue.enqueue("shadowops-canary-v1")
        first = self.queue.claim()
        self.queue.enqueue("gapforge-canary-v1")
        self.now = first["deadline"] + 1
        recovered = module.Queue(self.path, clock=lambda: self.now)
        self.assertIsNone(recovered.claim())
        active = recovered.status()["active"]
        self.assertEqual(active["state"], "cleanup-required")
        self.assertEqual(active["outcome"], "unknown")
        with self.assertRaises(ValueError):
            recovered.release(first["id"], "wrong", guest_destroyed=True)
        with self.assertRaises(ValueError):
            recovered.report(first["id"], first["lease"], "success")
        recovered.release(first["id"], first["lease"], guest_destroyed=True)
        self.assertEqual(recovered.claim()["recipe"], "gapforge-canary-v1")

    def test_concurrent_claim_has_exactly_one_winner(self):
        self.queue.enqueue("gapforge-canary-v1")
        self.queue.enqueue("shadowops-canary-v1")
        def claim(_):
            return module.Queue(self.path, clock=lambda: self.now).claim()
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            result = list(pool.map(claim, range(16)))
        self.assertEqual(sum(row is not None for row in result), 1)

    def test_input_policy_cancel_and_bounded_queue(self):
        for recipe, sha in (("other", None), ("chess-frontend-v1", "main"),
                            ("gapforge-canary-v1", "a" * 40)):
            with self.assertRaises(ValueError):
                self.queue.enqueue(recipe, sha)
        first = self.queue.enqueue("shadowops-canary-v1")
        self.queue.cancel(first["id"])
        self.assertIsNone(self.queue.claim())
        for n in range(module.MAX_QUEUED):
            self.queue.enqueue("chess-frontend-v1", format(n, "040x"))
        with self.assertRaises(ValueError):
            self.queue.enqueue("gapforge-canary-v1")

    def test_private_storage_and_unsupported_schema(self):
        self.queue.status()
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        with sqlite3.connect(self.path) as con:
            con.execute("PRAGMA user_version=99")
        with self.assertRaises(ValueError):
            self.queue.status()
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            self.queue.status()
        target = pathlib.Path(self.tmp.name) / "link.sqlite"
        target.symlink_to(self.path)
        with self.assertRaises(OSError):
            module.Queue(target).status()


if __name__ == "__main__":
    unittest.main()
