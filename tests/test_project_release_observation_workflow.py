"""Offline contracts for the trusted-main read-only fleet observer."""
from pathlib import Path
import json
import os
import tempfile
from unittest.mock import patch
import re
import unittest

WORKFLOW = (Path(__file__).resolve().parents[1]
            / ".github/workflows/project-release-observation.yml")


class FleetWorkflowTests(unittest.TestCase):
    def test_trusted_main_and_read_permissions_only(self):
        source = WORKFLOW.read_text()
        self.assertIn("on:\n  workflow_dispatch:\n  push:\n    branches: [main]\n    paths:\n      - '.github/workflows/project-release-observation.yml'\npermissions:", source)
        self.assertIn("permissions:\n  contents: read\n  actions: read\n", source)
        self.assertIn("(github.event_name == 'workflow_dispatch' || github.event_name == 'push') && github.ref == 'refs/heads/main' && github.repository == 'evilsysadmin/shadowops-infra'", source)
        self.assertIn("persist-credentials: false", source)
        self.assertNotRegex(source, r"(?m)^\s*(pull_request|pull_request_target|schedule|workflow_run):")
        self.assertNotRegex(source, r"(?m)^\s+\w+: write\s*$")

    def test_only_read_credentials_are_explicit_and_scoped_to_observation(self):
        source = WORKFLOW.read_text()
        self.assertEqual(set(re.findall(r"secrets\.([A-Z_]+)", source)),
                         {"TACTICAL_SOURCE_READ_TOKEN", "CLOUDFLARE_ACCOUNT_ID",
                          "CLOUDFLARE_INVENTORY_READ_TOKEN"})
        self.assertIn("MATTHIAS_BRIDGE_SQUAD_SOURCE_READ_TOKEN: ${{ github.token }}", source)
        self.assertEqual(source.count("        env:\n"), 1)
        self.assertNotIn("GH_TOKEN:", source)
        self.assertNotIn("CLOUDFLARE_API_TOKEN:", source)
        self.assertNotIn("environment:", source)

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
        block = source.split("      - name: Summarize read-only observations", 1)[1]
        python = block.split("          python3 - <<'PY'\n", 1)[1].split("          PY", 1)[0]
        script = "\n".join(line[10:] for line in python.splitlines())
        report = {"projects": [
            {"project": "tactical-shadowops", "status": "blocked",
             "reason": "source-read-credential-missing",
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
            with patch.dict(os.environ, {"RUNNER_TEMP": tmp, "GITHUB_STEP_SUMMARY": str(summary)}):
                exec(compile(script, "summary", "exec"), {})
            output = summary.read_text()
            self.assertIn("| tactical-shadowops | blocked | blocked | not-observed | wait-for-source-evidence | source-read-credential-missing; inventory-read-credential-missing |", output)
            self.assertIn("| matthias-bridge-squad | candidate-admitted | not-registered | not-observed | no-staging-action | - |", output)
            self.assertIn("No publication authorized.", output)
