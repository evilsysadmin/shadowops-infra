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

    def test_shared_reader_retries_transient_http_without_weakening_admission(self):
        import io
        import urllib.error
        from unittest.mock import MagicMock, patch
        import github_evidence_retry as retry
        reader = shared.GithubEvidenceReader(tactical.POLICY, "synthetic")
        path = "/repos/" + tactical.POLICY.repository + "/commits/main"
        error = lambda: urllib.error.HTTPError("https://api.github.com" + path, 503, "test", {}, None)
        response = MagicMock()
        response.status = 200
        response.read.return_value = b'{"sha": "' + b'a' * 40 + b'"}'
        context = MagicMock()
        context.__enter__.return_value = response
        reader.opener = MagicMock()
        reader.opener.open.side_effect = [error(), context]
        with patch.object(retry.time, "sleep"):
            self.assertEqual(shared.current_sha(reader, tactical.POLICY), "a" * 40)
        self.assertEqual(reader.opener.open.call_count, 2)
        reader.opener.reset_mock()
        reader.opener.open.side_effect = [error() for _ in range(5)]
        with patch.object(retry.time, "sleep"):
            with self.assertRaisesRegex(shared.AdmissionError, "GITHUB_UPSTREAM_UNAVAILABLE"):
                shared.current_sha(reader, tactical.POLICY)
        self.assertEqual(reader.opener.open.call_count, 5)

if __name__ == "__main__":
    unittest.main()
