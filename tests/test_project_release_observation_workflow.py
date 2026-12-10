"""Static contract for the manual read-only fleet observer."""
from pathlib import Path
import re
import unittest

WORKFLOW = (Path(__file__).resolve().parents[1]
            / ".github/workflows/project-release-observation.yml")


class FleetWorkflowTests(unittest.TestCase):
    def test_manual_trusted_main_and_read_permissions_only(self):
        source = WORKFLOW.read_text()
        self.assertIn("on:\n  workflow_dispatch:\npermissions:", source)
        self.assertIn("permissions:\n  contents: read\n  actions: read\n", source)
        self.assertIn("github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' && github.repository == 'evilsysadmin/shadowops-infra'", source)
        self.assertIn("persist-credentials: false", source)
        self.assertNotRegex(source, r"(?m)^\s*(push|pull_request|pull_request_target|schedule|workflow_run):")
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
