"""Offline contracts for machine-readable cutover evidence."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pawn_action_release_receipt as receipt
from pawn_action_source_admission import AdmissionError
from test_pawn_action_private_r2_publish import candidate, SHA


class ReceiptTests(unittest.TestCase):
    def fixture(self, root):
        path, manifest, _ = candidate(root)
        audit = {"host": receipt.HOST, "sourceSha": SHA, "release": manifest["release"],
                 "deploymentId": "active-deployment", "guestChecks": 360,
                 "authenticatedGameplay": "not-tested"}
        options = dict(source_sha=SHA, infra_sha="c" * 40, run_id=123, attempt=1,
                       previous_sha="b" * 40, previous_release="1" * 16)
        return path, manifest, audit, options

    def test_exact_receipt_has_lineage_and_manifest_digests_but_no_delete_authority(self):
        with tempfile.TemporaryDirectory() as directory:
            _, manifest, audit, opts = self.fixture(Path(directory))
            audit["privateProviderData"] = "do not copy"
            result = receipt.build_receipt(manifest, audit, **opts)
            self.assertEqual(result["release"], manifest["release"])
            self.assertEqual(result["previous"], {"sourceSha": "b" * 40, "release": "1" * 16})
            self.assertEqual(result["files"], [
                {field: row[field] for field in ("key", "bytes", "sha256")}
                for _, row in sorted(manifest["files"].items())])
            self.assertEqual(result["producer"]["runId"], 123)
            self.assertFalse(result["deletionAuthorized"])
            self.assertNotIn("do not copy", json.dumps(result))
            self.assertEqual(result["authenticatedGameplay"], "not-tested")

    def test_audit_and_predecessor_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            _, manifest, audit, opts = self.fixture(Path(directory))
            for key, bad in (("host", "other"), ("sourceSha", "b" * 40),
                             ("release", "2" * 16), ("guestChecks", True),
                             ("deploymentId", ""), ("authenticatedGameplay", "passed")):
                with self.subTest(key=key), self.assertRaises(AdmissionError):
                    receipt.build_receipt(manifest, {**audit, key: bad}, **opts)
            for changed in ({"previous_sha": ""}, {"previous_sha": SHA},
                            {"previous_release": manifest["release"]}, {"run_id": 0}):
                with self.subTest(changed=changed), self.assertRaises(AdmissionError):
                    receipt.build_receipt(manifest, audit, **{**opts, **changed})

    def test_cli_writes_only_exact_main_dispatch_and_single_audit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, _, audit, _ = self.fixture(root)
            evidence, output = root / "audit.txt", root / "receipt.json"
            line = receipt.PREFIX + json.dumps(audit) + "\n"
            evidence.write_text(line)
            args = ["--candidate", str(path), "--audit", str(evidence),
                    "--source-sha", SHA, "--out", str(output)]
            env = {"GITHUB_REPOSITORY": "evilsysadmin/shadowops-infra",
                   "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch",
                   "GITHUB_SHA": "c" * 40, "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1"}
            self.assertEqual(receipt.main(args, {**env, "GITHUB_REF": "refs/heads/topic"}), 1)
            self.assertFalse(output.exists())
            evidence.write_text(line + line)
            self.assertEqual(receipt.main(args, env), 1)
            self.assertFalse(output.exists())
            evidence.write_text(line)
            self.assertEqual(receipt.main(args, env), 0)
            original = output.read_bytes()
            self.assertIsNone(json.loads(original)["previous"])
            self.assertEqual(receipt.main(args, env), 1)
            self.assertEqual(output.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
