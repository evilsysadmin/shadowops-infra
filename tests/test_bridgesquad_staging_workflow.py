"""The one-click staging workflow is manual, protected, ordered and staging-only."""
from pathlib import Path
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
TEXT = (ROOT / ".github/workflows/bridgesquad-staging.yml").read_text()
FLOW = yaml.safe_load(TEXT)


class StagingWorkflowTests(unittest.TestCase):
    def test_delivery_queue_does_not_share_pr_contract_lock(self):
        group = FLOW['concurrency']
        self.assertIn("format('bridgesquad-staging-pr-{0}', github.run_id)", group['group'])
        self.assertIn("'bridgesquad-staging'", group['group'])
        self.assertIs(group['cancel-in-progress'], False)
        self.assertEqual(group['queue'], 'max')

    def test_mutating_job_is_manual_main_only_in_staging_environment(self):
        job = FLOW["jobs"]["activate"]
        self.assertIn("github.event_name == 'workflow_dispatch'", job["if"])
        self.assertIn("inputs.action == 'activate'", job["if"])
        self.assertIn("github.ref == 'refs/heads/main'", job["if"])
        self.assertEqual(job["environment"], "staging")
        self.assertEqual(job["needs"], "contracts")
        self.assertNotIn("secrets.", str(FLOW["jobs"]["contracts"]["steps"]))
        self.assertNotIn("environment", FLOW["jobs"]["contracts"])

    def test_order_seal_provision_bind_deploy_verify_then_dns_then_audit(self):
        runs = [s.get("run", "") for s in FLOW["jobs"]["activate"]["steps"]]
        idx = lambda needle: next(i for i, r in enumerate(runs) if needle in r)
        order = [idx("staging.py package"), idx("staging.py provision"), idx("staging.py bind"),
                 idx("wrangler@"), idx("staging.py postdeploy"), idx("staging.py attach"),
                 idx("staging.py audit")]
        self.assertEqual(order, sorted(order))
        deploy = runs[idx("wrangler@")]
        self.assertIn("--project-name bridgesquad-staging", deploy)
        self.assertNotIn("bridgesquad-production", TEXT)

    def test_routine_release_only_owner_dispatch_and_no_provision(self):
        job=FLOW["jobs"]["release"]
        self.assertIn("inputs.action == 'release'",job["if"])
        self.assertIn("github.actor == 'github-actions[bot]'",job["if"])
        self.assertIn("github.triggering_actor == 'github-actions[bot]'",job["if"])
        self.assertIn("inputs.infra_sha == github.sha",job["if"])
        self.assertEqual(job["environment"],"staging")
        self.assertEqual(job["permissions"],{"contents":"read","actions":"read","issues":"read"})
        steps="\n".join(step.get("run","") for step in job["steps"])
        for forbidden in ("staging.py provision","staging.py bind","staging.py attach","OCI_PRIVATE_KEY","bridgesquad-production"):
            self.assertNotIn(forbidden,steps)
        self.assertGreaterEqual(steps.count("bridge-release-admission"),3)
        self.assertGreaterEqual(steps.count("release-preflight"),2)
        self.assertIn("--project-name bridgesquad-staging",steps)
        self.assertIn("BRIDGESQUAD_ROUTINE_ALREADY_CURRENT_NO_WRITE",steps)
        self.assertIn("release-audit",steps)

    def test_read_only_release_audit_is_separate_and_no_redeployment(self):
        job=FLOW["jobs"]["audit-release"]
        self.assertIn("inputs.action == 'release-audit'",job["if"])
        self.assertIn("github.actor == 'github-actions[bot]'",job["if"])
        self.assertIn("inputs.infra_sha == github.sha",job["if"])
        self.assertEqual(job["environment"],"staging")
        self.assertEqual(job["permissions"],{"contents":"read","issues":"read"})
        steps="\n".join(step.get("run","") for step in job["steps"])
        self.assertIn("bridge-release-audit-admission",steps)
        self.assertIn("staging.py release-audit",steps)
        for forbidden in ("wrangler", "provision", "staging.py bind", "staging.py attach", "OCI_PRIVATE_KEY", "staging.py package"):
            self.assertNotIn(forbidden,steps)
        routine="\n".join(step.get("run","") for step in FLOW["jobs"]["release"]["steps"])
        self.assertEqual(routine.count('staging.py release-audit'),1)
        self.assertNotIn('staging.py postdeploy',routine)
        self.assertNotIn('for attempt in $(seq',routine)

    def test_no_untrusted_input_is_interpolated_into_shell(self):
        for job in FLOW["jobs"].values():
            for step in job.get("steps", []):
                self.assertNotIn("${{ inputs.", step.get("run", ""))


if __name__ == "__main__":
    unittest.main()
