"""Protected canary workflow boundary; never execute browser login in PR CI."""
import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
WORKFLOW=(ROOT/".github/workflows/tactical-live-continuity.yml").read_text()
SCRIPT=(ROOT/"scripts/tactical_live_continuity.mjs").read_text()

class TacticalContinuityTests(unittest.TestCase):
    def test_only_trusted_main_and_opt_in_can_access_secrets(self):
        contract,observe=WORKFLOW.split("  observe:\n",1)
        self.assertNotIn("secrets.",contract)
        self.assertIn("github.repository == 'evilsysadmin/shadowops-infra'",observe)
        self.assertIn("github.ref == 'refs/heads/main'",observe)
        self.assertIn("github.event_name == 'workflow_dispatch'",observe)
        self.assertIn("vars.TACTICAL_CANARY_ENABLED == 'true'",observe)
        self.assertNotRegex(WORKFLOW,r"(?m)^  (schedule|workflow_run|push|repository_dispatch):")
        self.assertNotIn("TACTICAL_CANARY_SCHEDULE_ENABLED",WORKFLOW)
        self.assertIn("workflow_dispatch:",contract)
        self.assertIn("pull_request:",contract)
        self.assertIn("name: tactical-continuity",observe)

    def test_no_deploy_authority_or_browser_artifacts(self):
        self.assertIn("permissions:\n  contents: read",WORKFLOW)
        for word in ("actions: write","contents: write","CLOUDFLARE_API_TOKEN","OCI_PRIVATE_KEY",
                     "gh workflow run","wrangler","upload-artifact","storageState","screenshot(","tracing.start"):
            with self.subTest(word=word):
                self.assertNotIn(word,WORKFLOW)
                self.assertNotIn(word,SCRIPT)
        install,login=WORKFLOW.split("      - name: Observe live synthetic session",1)
        self.assertNotIn("secrets.",install)
        for key in ("USERNAME","PASSWORD","SUBJECT"):
            self.assertIn("secrets.TACTICAL_CANARY_"+key,login)
            self.assertIn("delete process.env.TACTICAL_CANARY_"+key,SCRIPT)
        self.assertIn("playwright@1.56.1",install)
        self.assertIn("--ignore-scripts",install)

    def test_no_false_success_and_check_subject_before_mission(self):
        self.assertLess(SCRIPT.index("if(!check.sameSubject"),SCRIPT.index("locator('#open-briefing')"))
        self.assertIn("row.sameDocument===true",SCRIPT)
        self.assertIn("Date.now()-changed>=90000",SCRIPT)
        self.assertIn("renewal>0&&exchange>0&&failures===0",SCRIPT)
        self.assertIn("inconclusive-no-release",SCRIPT)
        self.assertIn("if(!passed)process.exitCode=2",SCRIPT)
        self.assertIn("STAGES.has(rawStage)",SCRIPT)

if __name__=="__main__":
    unittest.main()
