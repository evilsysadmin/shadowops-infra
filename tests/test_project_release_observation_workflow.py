"""Offline contracts for the trusted-main read-only fleet observer."""
from pathlib import Path
import json
import os
import tempfile
from unittest.mock import patch
import re
import runpy
import sys
import unittest

WORKFLOW = (Path(__file__).resolve().parents[1]
            / ".github/workflows/project-release-observation.yml")


class FleetWorkflowTests(unittest.TestCase):
    def test_trusted_main_and_read_permissions_only(self):
        source = WORKFLOW.read_text()
        header = source.split("\npermissions:", 1)[0]
        self.assertIn("on:\n  workflow_dispatch:\n  schedule:\n", header)
        self.assertIn("  push:\n    branches: [main]\n    paths:\n", header)
        self.assertEqual(re.findall(r"(?m)^    - cron: '([^']+)'$", header), ["41 2,8,14,20 * * *"])
        # Exact scope: no blanket push trigger or credentialed PR path.
        self.assertEqual(re.findall(r"(?m)^      - '([^']+)'$", header), [
            ".github/workflows/project-release-observation.yml",
            "scripts/project_release_reconcile.py",
            "scripts/a1_registered_candidate_observation.py",
            "scripts/a1_backend_source_lineage.py",
            "config/a1-releases/registered-tactical.json",
            "scripts/project_release_summary.py",
            "scripts/project_release_admission.py",
            "scripts/github_evidence_retry.py",
            "scripts/project_pages_inventory.py",
            "scripts/project_staging_protection.py",
            "scripts/project_source_read_report.py",
            "scripts/project_onboarding.py",
            "config/release-sources/**",
            "config/projects/**",
            "observability/chronicles-deploys/fleet_observation.py",
        ])
        self.assertIn("permissions:\n  contents: read\n  actions: read\n", source)
        self.assertIn("(github.event_name == 'workflow_dispatch' || github.event_name == 'push' || github.event_name == 'schedule') && github.ref == 'refs/heads/main' && github.repository == 'evilsysadmin/shadowops-infra'", source)
        self.assertIn("persist-credentials: false", source)
        self.assertNotRegex(source, r"(?m)^\s*(pull_request|pull_request_target|workflow_run):")
        self.assertNotRegex(source, r"(?m)^\s+\w+: write\s*$")

    def test_only_read_credentials_are_explicit_and_scoped_to_observation(self):
        source = WORKFLOW.read_text()
        self.assertEqual(set(re.findall(r"secrets\.([A-Z_]+)", source)),
                         {"TACTICAL_SOURCE_READ_TOKEN", "CLOUDFLARE_ACCOUNT_ID",
                          "CLOUDFLARE_INVENTORY_READ_TOKEN",
                          "SHADOWOPS_SOURCE_READ_APP_PRIVATE_KEY"})
        self.assertIn("MATTHIAS_BRIDGE_SQUAD_SOURCE_READ_TOKEN: ${{ github.token }}", source)
        self.assertEqual(source.count("        env:\n"), 1)
        self.assertNotIn("GH_TOKEN:", source)
        self.assertNotIn("CLOUDFLARE_API_TOKEN:", source)
        self.assertNotIn("environment:", source)

    def test_app_mode_pins_repository_permissions_and_never_falls_back(self):
        source = WORKFLOW.read_text()
        block = source.split("      - id: tactical-app-token\n", 1)[1].split("      - id: observe\n", 1)[0]
        self.assertIn("if: vars.SHADOWOPS_SOURCE_READ_AUTH == 'github-app'", block)
        self.assertIn("uses: actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc", block)
        self.assertIn("client-id: ${{ vars.SHADOWOPS_SOURCE_READ_APP_CLIENT_ID }}", block)
        self.assertIn("private-key: ${{ secrets.SHADOWOPS_SOURCE_READ_APP_PRIVATE_KEY }}", block)
        self.assertIn("owner: evilsysadmin\n          repositories: tactical-shadowops\n          permission-contents: read\n          permission-actions: read", block)
        self.assertNotIn("skip-token-revoke", block)
        self.assertNotIn("permission-", block.replace("permission-contents: read", "").replace("permission-actions: read", ""))
        self.assertIn("TACTICAL_SOURCE_READ_TOKEN: ${{ (vars.SHADOWOPS_SOURCE_READ_AUTH == 'github-app' && steps.tactical-app-token.outputs.token) || ((vars.SHADOWOPS_SOURCE_READ_AUTH == '' || vars.SHADOWOPS_SOURCE_READ_AUTH == 'legacy') && secrets.TACTICAL_SOURCE_READ_TOKEN) || '' }}", source)
        self.assertIn("if: ${{ !cancelled() && steps.contracts.outcome == 'success' }}", source)

    def test_partial_failure_remains_failure_but_report_retained(self):
        source = WORKFLOW.read_text()
        self.assertIn('python3 scripts/project_release_reconcile.py --observe-staging --observe-protection --plan > "$RUNNER_TEMP/fleet-release-report.json"', source)
        self.assertNotIn("continue-on-error", source)
        self.assertNotIn("|| true", source)
        self.assertEqual(source.count("if: always() && (steps.observe.outcome == 'success' || steps.observe.outcome == 'failure')"), 2)
        self.assertIn("retention-days: 3", source)
        self.assertIn("if-no-files-found: error", source)
        self.assertNotRegex(source, r"gh workflow run|wrangler|oci |curl |git push")

    def test_actual_summary_preserves_blocked_rows(self):
        source = WORKFLOW.read_text()
        self.assertIn('python3 scripts/project_release_summary.py "$RUNNER_TEMP/fleet-release-report.json"', source)
        script = WORKFLOW.parents[2] / "scripts/project_release_summary.py"
        report = {"publish_authorized": False, "deployment": "not-verified", "projects": [
            {"project": "tactical-shadowops", "status": "blocked",
             "reason": "source-read-credential-missing",
             "github_transport": {"attempts": 5, "retries": 4, "recovered": 0, "unavailable": 1},
             "staging": {"status": "blocked", "reason": "inventory-read-credential-missing"}},
            {"project": "matthias-bridge-squad", "status": "candidate-admitted",
             "staging": {"status": "not-registered"}}],
            "plan": {"projects": [
                {"project": "tactical-shadowops", "action": "wait-for-source-evidence"},
                {"project": "matthias-bridge-squad", "action": "no-staging-action"}]}}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "fleet-release-report.json").write_text(json.dumps(report))
            summary = root / "summary.md"
            with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}), \
                 patch.object(sys, "argv", [str(script), str(root / "fleet-release-report.json")]):
                with self.assertRaises(SystemExit) as completed:
                    runpy.run_path(str(script), run_name="__main__")
                self.assertEqual(completed.exception.code, 0)
            output = summary.read_text()
            self.assertIn("| tactical-shadowops | blocked | blocked | not-observed | wait-for-source-evidence | source-read-credential-missing; inventory-read-credential-missing |", output)
            self.assertIn("| matthias-bridge-squad | candidate-admitted | not-registered | not-observed | no-staging-action | - |", output)
            self.assertIn("No publication authorized.", output)
            self.assertIn("| tactical-shadowops | 5 | 4 | 0 | 1 |", output)

    def test_summary_rejects_authorizing_report(self):
        script = WORKFLOW.parents[2] / "scripts/project_release_summary.py"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = root / "report.json"
            report.write_text(json.dumps({"publish_authorized": True, "deployment": "not-verified"}))
            summary = root / "summary.md"
            with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}), \
                 patch.object(sys, "argv", [str(script), str(report)]):
                with self.assertRaises(SystemExit) as completed:
                    runpy.run_path(str(script), run_name="__main__")
                self.assertEqual(completed.exception.code, 1)
            self.assertIn("No valid report produced", summary.read_text())
