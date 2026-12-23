"""Offline consolidation contracts; receipts are metadata, never deploy permits."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import project_source_read_report as reports
import project_onboarding as onboarding

NAME = "tactical-shadowops"
SHA = "a"*40
INFRA = "b"*40
WORKFLOW = ROOT / ".github/workflows/project-source-read-matrix.yml"


class ReportTests(unittest.TestCase):
    def proof(self):
        policy, _ = onboarding.release_registration(NAME)
        return {"project": NAME, "admission": "metadata-only", "archive": "not-verified",
                "deployment": "not-verified", "proof": {"source_sha": SHA, "run_id": 7,
                    "artifact_id": 9, "artifact_digest": "sha256:" + "c"*64,
                    "artifact_name": policy.artifact_prefix + SHA}}

    def write(self, directory, receipt, attempt="2"):
        path = Path(directory) / f"source-read-proof-{NAME}-123-{attempt}" / "source-proof.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(receipt))
        return path

    def report(self, directory):
        return reports.consolidate(directory, run_id="123", attempt="2", infra_sha=INFRA)

    def test_empty_private_matrix_still_produces_valid_advisory_report(self):
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(reports.matrix, "matrix", return_value={"include": []}):
            root = Path(tmp)
            result = self.report(root / "no-private-receipts")
            self.assertEqual(result["projects"], [])
            self.assertFalse(result["publish_authorized"])
            self.assertEqual(result["deployment"], "not-verified")
            path = root / "report.json"
            path.write_text(json.dumps(result))
            self.assertEqual(reports.load_consolidated(
                path, run_id="123", attempt="2", infra_sha=INFRA), {})
            result["projects"] = [{"project": NAME}]
            path.write_text(json.dumps(result))
            with self.assertRaises(onboarding.OnboardingError):
                reports.load_consolidated(path, run_id="123", attempt="2", infra_sha=INFRA)

    def test_exact_attempt_and_metadata_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, self.proof(), attempt="1")
            row = self.report(tmp)["projects"][0]
            self.assertEqual(row["reason"], "source-proof-missing")
            self.write(tmp, self.proof())
            result = self.report(tmp)
            row = result["projects"][0]
            self.assertEqual(row["status"], "metadata-observed")
            self.assertEqual(row["repository"], "evilsysadmin/" + NAME)
            self.assertEqual(row["proof"]["source_sha"], SHA)
            self.assertEqual(result["infra_run_attempt"], "2")
            self.assertEqual(result["infra_sha"], INFRA)
            self.assertFalse(result["publish_authorized"])
            self.assertFalse(row["publish_authorized"])
            self.assertEqual(result["deployment"], "not-verified")

    def test_invalid_receipts_never_escape(self):
        for field, value in (("source_sha", "bad"), ("artifact_name", "other-" + SHA),
                             ("artifact_digest", "secret-detail"), ("run_id", True),
                             ("artifact_id", 0)):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as tmp:
                receipt = self.proof()
                receipt["proof"][field] = value
                self.write(tmp, receipt)
                result = self.report(tmp)
                self.assertEqual(result["projects"][0]["reason"], "source-proof-invalid")
                self.assertNotIn("proof", result["projects"][0])
                self.assertNotIn("secret-detail", json.dumps(result))

    def test_unknown_fields_wrong_project_and_oversize_block(self):
        for changes in ({"project": "other"}, {"token": "secret-detail"},
                        {"archive": "verified"}):
            with tempfile.TemporaryDirectory() as tmp:
                self.write(tmp, dict(self.proof(), **changes))
                self.assertEqual(self.report(tmp)["projects"][0]["reason"], "source-proof-invalid")
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, self.proof())
            path.write_bytes(b"x" * (reports.MAX_RECEIPT_BYTES + 1))
            self.assertEqual(self.report(tmp)["projects"][0]["reason"], "source-proof-invalid")

    def test_workflow_consolidator_has_no_credentials_and_same_run_download(self):
        block = WORKFLOW.read_text().split("  fleet:\n", 1)[1].split("      - id: reconcile\n", 1)[0]
        self.assertIn("needs: [discover, observe]", block)
        self.assertIn("pattern: source-read-proof-*-\u0024{{ github.run_id }}-\u0024{{ github.run_attempt }}", block)
        self.assertIn("steps.report-contracts.outcome == 'success'", block)
        self.assertNotIn("secrets.", block)
        self.assertNotIn("GH_TOKEN", block)
        self.assertNotIn("run-id:", block)
        self.assertNotIn("continue-on-error", block)

    def test_load_consolidated_binds_run_attempt_catalog_and_proof(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, self.proof())
            report = self.report(tmp)
            path = Path(tmp) / "report.json"
            path.write_text(json.dumps(report))
            args = {"run_id": "123", "attempt": "2", "infra_sha": INFRA}
            rows = reports.load_consolidated(path, **args)
            self.assertEqual(rows[NAME]["status"], "metadata-observed")
            for changes in ({"attempt": "1"}, {"run_id": "124"}, {"infra_sha": SHA}):
                with self.assertRaises(onboarding.OnboardingError):
                    reports.load_consolidated(path, **(args | changes))
            report["projects"][0]["proof"]["artifact_name"] = "foreign"
            path.write_text(json.dumps(report))
            with self.assertRaises(onboarding.OnboardingError):
                reports.load_consolidated(path, **args)

    def test_load_rejects_missing_duplicate_or_authorizing_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, self.proof())
            report = self.report(tmp)
            path = Path(tmp) / "report.json"
            args = {"run_id": "123", "attempt": "2", "infra_sha": INFRA}
            for altered in (dict(report, projects=[]),
                            dict(report, projects=report["projects"] * 2),
                            dict(report, publish_authorized=True)):
                path.write_text(json.dumps(altered))
                with self.assertRaises(onboarding.OnboardingError):
                    reports.load_consolidated(path, **args)

    def test_fleet_consumes_exact_same_run_report_without_private_credentials(self):
        block = WORKFLOW.read_text().split("  fleet:\n", 1)[1]
        self.assertIn("needs: [discover, observe]", block)
        fleet_gate = block.split("    runs-on:", 1)[0]
        self.assertNotIn("needs.discover.outputs.count != '0'", fleet_gate)
        download = block.split("      - id: download", 1)[1].split("      - id: report", 1)[0]
        self.assertIn("if: needs.discover.outputs.count != '0'", download)
        self.assertIn("steps.report.outcome == 'failure'", block)
        self.assertIn("steps.report.outcome == 'success'", block)
        self.assertIn("steps.retain-source-report.outcome == 'success'", block)
        self.assertNotIn("  consolidate:\n", WORKFLOW.read_text())
        self.assertEqual(block.count("uses: actions/download-artifact@v4"), 1)
        self.assertEqual(block.count("uses: actions/checkout@v5"), 1)
        self.assertIn("vars.SHADOWOPS_SOURCE_READ_AUTH == 'github-app'", block)
        self.assertIn("github.ref == 'refs/heads/main'", block)
        self.assertIn("name: source-read-report-${{ github.run_id }}-${{ github.run_attempt }}", block)
        self.assertIn('--matrix-report "$RUNNER_TEMP/source-read-report.json" --observe-staging --observe-protection --plan', block)
        self.assertIn("MATTHIAS_BRIDGE_SQUAD_SOURCE_READ_TOKEN: ${{ github.token }}", block)
        self.assertIn("CLOUDFLARE_INVENTORY_READ_TOKEN: ${{ secrets.CLOUDFLARE_INVENTORY_READ_TOKEN }}", block)
        self.assertNotIn("TACTICAL_SOURCE_READ_TOKEN", block)
        self.assertNotIn("SHADOWOPS_SOURCE_READ_APP_PRIVATE_KEY", block)
        self.assertNotIn("CLOUDFLARE_API_TOKEN:", block)
        self.assertNotIn("GH_TOKEN:", block)
        self.assertNotIn("run-id:", block)
        self.assertNotIn("continue-on-error", block)
        self.assertNotIn("environment:", block)
        self.assertIn("if: always() && (steps.reconcile.outcome == 'success' || steps.reconcile.outcome == 'failure')", block)
        self.assertIn('python3 scripts/project_release_summary.py "$RUNNER_TEMP/matrix-fleet-report.json"', block)
