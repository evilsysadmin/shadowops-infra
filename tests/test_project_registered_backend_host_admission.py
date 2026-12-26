"""Synthetic signed-verifier output; no credentials, provider operations or root."""
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import project_registered_backend as backend
import project_registered_backend_host_admission as admission
from project_registered_backend_snapshot import SnapshotBlocked

PROJECT = "tactics-of-matthias"
SPEC = backend.target(PROJECT)
INFRA = "a"*40
SOURCE = "b"*40
DIGEST = "sha256:" + "c"*64


def receipt(*, cert=None, subject=None, predicate=None):
    return [{"verificationResult": {"signature": {"certificate": cert or {
        "sourceRepositoryIdentifier": "1440965182", "sourceRepositoryOwnerIdentifier": "12677236"}},
        "statement": {"predicateType": predicate or admission.PROVENANCE,
                      "subject": [subject or {"name": SPEC["image"], "digest": {"sha256": DIGEST[7:]}}]}}}]


class AdmissionTests(unittest.TestCase):
    def test_exact_signed_subject_and_repository(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, json.dumps(receipt()), ""))
        self.assertTrue(admission.image_attested(SPEC, SOURCE, DIGEST, runner=runner))
        args = runner.call_args.args[0]
        self.assertIn("--bundle-from-oci", args)
        self.assertIn("oci://" + SPEC["image"] + "@" + DIGEST, args)
        self.assertIn(SPEC["source_repository"] + "/.github/workflows/api.yml", args)
        self.assertIn(SOURCE, args)
        self.assertNotIn("GH_TOKEN", runner.call_args.kwargs["env"])
        self.assertNotIn("GITHUB_TOKEN", runner.call_args.kwargs["env"])
        for bad in (
            receipt(cert={"sourceRepositoryIdentifier": "1", "sourceRepositoryOwnerIdentifier": "12677236"}),
            receipt(cert={"sourceRepositoryIdentifier": "1440965182", "sourceRepositoryOwnerIdentifier": "0"}),
            receipt(subject={"name": "other/image", "digest": {"sha256": DIGEST[7:]}}),
            receipt(subject={"name": SPEC["image"], "digest": {"sha256": "d"*64}}),
            receipt(predicate="other"), [], {"invalid": True},
        ):
            runner.return_value = subprocess.CompletedProcess([], 0, json.dumps(bad), "")
            with self.assertRaises(SnapshotBlocked):
                admission.image_attested(SPEC, SOURCE, DIGEST, runner=runner)

    def test_current_main_fenced_before_and_after_verifying(self):
        main = Mock(side_effect=[INFRA, SOURCE, INFRA, SOURCE])
        attest = Mock(return_value=True)
        self.assertTrue(admission.admit(SPEC, INFRA, SOURCE, DIGEST, main=main, attest=attest))
        self.assertEqual(main.call_count, 4)
        attest.assert_called_once_with(SPEC, SOURCE, DIGEST)
        main = Mock(side_effect=[INFRA, SOURCE, "d"*40])
        with self.assertRaisesRegex(SnapshotBlocked, "infra-revision-changed"):
            admission.admit(SPEC, INFRA, SOURCE, DIGEST, main=main, attest=attest)
        main = Mock(side_effect=[INFRA, "e"*40])
        with self.assertRaisesRegex(SnapshotBlocked, "source-revision-changed"):
            admission.admit(SPEC, INFRA, SOURCE, DIGEST, main=main, attest=attest)

    def test_remote_fixed_ref_only_no_caller_url(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, SOURCE+"\trefs/heads/main\n", ""))
        self.assertEqual(admission.source_main(SPEC["source_repository"], runner=runner), SOURCE)
        self.assertEqual(runner.call_args.args[0][-2:],
                         ["https://github.com/evilsysadmin/tactics-of-matthias.git", "refs/heads/main"])
        for repo in ("https://evil.example/", "other/repo", "evilsysadmin/../repo"):
            with self.assertRaises(SnapshotBlocked):
                admission.source_main(repo, runner=runner)
        runner.return_value = subprocess.CompletedProcess([], 0, SOURCE+"\trefs/heads/evil\n", "")
        with self.assertRaises(SnapshotBlocked):
            admission.source_main(SPEC["source_repository"], runner=runner)


if __name__ == "__main__":
    unittest.main()
