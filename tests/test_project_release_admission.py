import hashlib
import tempfile
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_release_admission as shared
import tactical_source_admission as tactical
import bridgesquad_source_admission as bridge


class SharedPolicyTests(unittest.TestCase):
    def test_archive_byte_integrity_and_bounds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "candidate.zip"
            data = b"immutable test bytes"
            path.write_bytes(data)
            digest = "sha256:" + hashlib.sha256(data).hexdigest()
            self.assertEqual(shared.verified_archive_bytes(path, digest, len(data)), data)
            for bad_digest, budget in ((None, len(data)), ("sha256:" + "0"*64, len(data)),
                                       (digest, len(data)-1), (digest, True),
                                       (digest, 50*1024*1024+1)):
                with self.subTest(digest=bad_digest, budget=budget):
                    with self.assertRaises(shared.AdmissionError):
                        shared.verified_archive_bytes(path, bad_digest, budget)
            linked = root / "link.zip"
            linked.symlink_to(path)
            for bad_path in (linked, root, root / "missing.zip"):
                with self.assertRaises(shared.AdmissionError):
                    shared.verified_archive_bytes(bad_path, digest, len(data))
            path.write_bytes(b"")
            with self.assertRaises(shared.AdmissionError):
                shared.verified_archive_bytes(path, "sha256:" + hashlib.sha256(b"").hexdigest(), len(data))

    def test_both_game_validators_reject_linked_artifact_before_zip_parse(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "candidate.zip"
            path.write_bytes(b"candidate")
            linked = path.with_name("link.zip")
            linked.symlink_to(path)
            digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
            with self.assertRaisesRegex(shared.AdmissionError, "linked"):
                tactical.verify_archive(linked, digest)
            with self.assertRaisesRegex(shared.AdmissionError, "linked"):
                bridge.verify_archive(linked, digest, "a"*40)

    def test_existing_adapters_share_core_without_weakening_bridge(self):
        self.assertIs(tactical.AdmissionError, shared.AdmissionError)
        self.assertIs(bridge.AdmissionError, shared.AdmissionError)
        self.assertEqual(tactical.POLICY.max_zip, tactical.MAX_ZIP)
        self.assertEqual(bridge.POLICY.max_zip, bridge.MAX_ZIP)
        self.assertTrue(bridge.POLICY.require_head_repository)
        self.assertTrue(bridge.POLICY.require_artifact_run)

    def test_new_policy_defaults_strict_and_rejects_untrusted_paths(self):
        args = ("evilsysadmin/new-game", "ci.yml", (("validate", frozenset({"Build"})),),
                "new-game-staging-", 1000)
        policy = shared.ReleasePolicy(*args)
        self.assertTrue(policy.require_head_repository)
        self.assertTrue(policy.require_artifact_run)
        for index, value in ((0, "attacker/game"), (1, "../ci.yml"),
                             (3, "../release-"), (4, True), (2, ())):
            bad = list(args)
            bad[index] = value
            with self.assertRaises(shared.AdmissionError):
                shared.ReleasePolicy(*bad)

if __name__ == "__main__":
    unittest.main()
