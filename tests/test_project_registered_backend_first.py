"""Transaction ordering with a synthetic runtime, no Docker/Vault/host writes."""
from pathlib import Path
import sys
import subprocess
import tempfile
from unittest.mock import patch
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import project_registered_backend_first as first

PROJECT = "tactics-of-matthias"
INFRA = "a"*40
SOURCE = "b"*40
DIGEST = "sha256:" + "c"*64
BUNDLE = {"schema_version": 1, "project": PROJECT, "environment": "staging",
          "mongo_uri": "mongodb+srv://fixture:synthetic@sample.mongodb.net/shadowops_tactics_staging?tls=true&authSource=admin",
          "identity_service_proof": "soc1_"+"Q"*43, "tunnel_token": "Z"*40}


class TransactionTests(unittest.TestCase):
    def run_transaction(self, fail=None, rollback_fail=False):
        self.events = []
        events = self.events
        def event(name):
            events.append(name)
            if name == fail or (name == "down" and rollback_fail):
                raise ValueError("synthetic private data must not escape")
        class Files:
            def __init__(self, spec):
                event("files")
            def prepare(self, cfg, env):
                assert set(env) == {"api.env", "tunnel.env"}
                assert set(cfg["services"]) == {"api", "tunnel"}
                event("prepare")
            def receipt(self, value):
                assert not value["publication_verified"]
                event("receipt")
            def discard(self):
                event("discard")
        return first.first_release(PROJECT, INFRA, SOURCE, DIGEST, ROOT, BUNDLE,
                                   admit=lambda *a: event("admit"), pull=lambda *a: event("pull"),
                                   plan=lambda *a: event("plan"), files_factory=Files,
                                   compose=lambda spec, action: event(action),
                                   ready=lambda *a: event("ready"), tunnel=lambda *a: event("tunnel"),
                                   absent=lambda *a: event("absent"))

    def test_api_ready_before_tunnel_and_exact_receipt(self):
        receipt = self.run_transaction()
        self.assertEqual(self.events, ["admit","plan","pull","admit","plan","files","prepare",
                                      "config","start-api","ready","admit","start-tunnel","tunnel","ready","admit","receipt"])
        self.assertEqual(receipt["source_sha"], SOURCE)
        self.assertEqual(receipt["digest"], DIGEST)
        self.assertTrue(receipt["api_ready"])
        self.assertFalse(receipt["publication_verified"])

    def test_failed_api_never_exposes_tunnel(self):
        with self.assertRaisesRegex(first.FirstBlocked, "rollback-verified"):
            self.run_transaction(fail="ready")
        self.assertNotIn("start-tunnel", self.events)
        self.assertEqual(self.events[-3:], ["down", "absent", "discard"])

    def test_failed_tunnel_rolls_back_only_new_project(self):
        with self.assertRaisesRegex(first.FirstBlocked, "rollback-verified"):
            self.run_transaction(fail="tunnel")
        self.assertEqual(self.events[-3:], ["down", "absent", "discard"])
        self.assertNotIn("receipt", self.events)

    def test_failed_rollback_quarantines(self):
        with self.assertRaisesRegex(first.FirstBlocked, "rollback-unverified-stop"):
            self.run_transaction(fail="ready", rollback_fail=True)
        self.assertNotIn("discard", self.events)

    def test_preexisting_host_stops_before_cache_or_runtime(self):
        with self.assertRaises(ValueError):
            self.run_transaction(fail="plan")
        self.assertEqual(self.events, ["admit", "plan"])

    def test_failed_config_discards_only_private_files_without_docker_mutation(self):
        with self.assertRaisesRegex(first.FirstBlocked, "rollback-verified"):
            self.run_transaction(fail="config")
        self.assertNotIn("down", self.events)
        self.assertEqual(self.events[-1], "discard")

    def test_private_files_are_atomic_no_replace(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "api.env"
            with patch.object(first, "root_directory"):
                first.write_private(path, "fixture")
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                with self.assertRaises(FileExistsError):
                    first.write_private(path, "other")
                self.assertEqual(path.read_text(), "fixture")
                self.assertEqual(list(path.parent.iterdir()), [path])

    def test_compose_uses_pinned_project_and_no_implicit_pull(self):
        calls = []
        def run(args, **kwargs):
            calls.append(args)
            return subprocess.CompletedProcess(args, 0, "", "")
        spec = first.backend.target(PROJECT, ROOT)
        first.compose_call(spec, "start-api", runner=run)
        first.compose_call(spec, "down", runner=run)
        self.assertIn("shadowops-tactics-staging", calls[0])
        self.assertIn("/etc/shadowops/tactics-api-staging/compose.json", calls[0])
        self.assertEqual(calls[0][-7:], ["up", "-d", "--no-deps", "--no-build", "--pull", "never", "api"])
        self.assertNotIn("--volumes", calls[1])
        self.assertNotIn("--remove-orphans", calls[1])
        with self.assertRaises(ValueError):
            first.compose_call(spec, "exec", runner=run)


if __name__ == "__main__":
    unittest.main()
