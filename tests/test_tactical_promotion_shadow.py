import sys
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import tactical_promotion_shadow as shadow
import project_release_admission as admission

class ShadowTests(unittest.TestCase):
    def test_exact_canonical_is_supplied_to_planner(self):
        reader = Mock()
        factory = Mock(return_value=reader)
        with patch.object(shadow.pages,"observe_canonical",return_value={
                "status":"canonical-observed","canonical_sha":"a"*40}) as canonical, \
             patch.object(shadow.promotion,"plan_promotion",return_value={
                "status":"candidate-admitted","publish_authorized":False}) as plan:
            result = shadow.observe(client="client",reader_factory=factory)
        canonical.assert_called_once_with("client",project_name="tactical-staging",
                                       hostname="staging.tactical.shadowops.dpdns.org")
        plan.assert_called_once_with(reader,factory.call_args.args[0],"a"*40)
        self.assertFalse(result["publish_authorized"])

    def test_no_canonical_never_calls_candidate_planner(self):
        factory = Mock()
        with patch.object(shadow.pages,"observe_canonical",return_value={"status":"blocked"}):
            result = shadow.observe(client="client",reader_factory=factory)
        self.assertEqual(result["status"],"canonical-not-observed")
        self.assertFalse(result["publish_authorized"])
        factory.assert_not_called()

    def test_blocked_observation_never_exports_outputs_or_error_payload(self):
        from contextlib import redirect_stdout
        from io import StringIO
        stdout = StringIO()
        with patch.object(shadow.pages,"CloudflareClient"), \
             patch.object(shadow,"observe",side_effect=admission.AdmissionError("private diagnostic")), \
             redirect_stdout(stdout):
            self.assertEqual(shadow.main(),0)
        self.assertEqual(stdout.getvalue().strip(),
                         "TACTICAL_PROMOTION_SHADOW status=blocked publish_authorized=false")

    def test_shadow_is_not_authoritative_and_has_no_step_output(self):
        workflow = (Path(__file__).resolve().parents[1]/".github/workflows/tactical-staging.yml").read_text()
        block = workflow.split("      - name: Observe immutable promotion candidate",1)[1].split("      - id: admit",1)[0]
        self.assertIn("continue-on-error: true",block)
        self.assertNotIn("GITHUB_OUTPUT",block)
        self.assertNotIn("steps.promotion",workflow)
        self.assertIn("proof = shared.admit(reader, os.environ",workflow)

if __name__ == "__main__":
    unittest.main()
