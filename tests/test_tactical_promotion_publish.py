import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import tactical_promotion_publish as adapter
import project_release_admission as admission

A, B = "a"*40, "b"*40
DIGEST = "sha256:" + "f"*64
PLAN = {"status":"candidate-admitted","canonical_sha":A,"source_sha":B,
        "publish_authorized":False,"proof":{"source_sha":B,"run_id":12,
        "artifact_id":34,"artifact_digest":DIGEST,"artifact_name":"tactical-staging-"+B}}
WORKFLOW = Path(__file__).resolve().parents[1]/".github/workflows/tactical-staging.yml"

class PromotionPublisherTests(unittest.TestCase):
    def test_select_pins_exact_artifact_after_revalidation(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin = Path(tmp)/"pin.json"
            observe = Mock(return_value=A)
            with patch.object(adapter.promotion,"plan_promotion",return_value=PLAN), \
                 patch.object(adapter.promotion,"revalidate_promotion") as verify:
                output = adapter.select("reader","policy",observe,pin)
            self.assertEqual(json.loads(pin.read_text()),PLAN)
            verify.assert_called_once_with("reader","policy",PLAN,observe)
            self.assertEqual(output,{"admitted":"true","promotion":"true","source_sha":B,
                                    "run_id":12,"artifact_id":34,"artifact_digest":DIGEST})

    def test_no_candidate_is_noop_without_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin = Path(tmp)/"pin.json"
            with patch.object(adapter.promotion,"plan_promotion",return_value={
                "status":"no-forward-green-candidate"}), \
                 patch.object(adapter.promotion,"revalidate_promotion") as verify:
                self.assertEqual(adapter.select(None,None,lambda:A,pin),{"admitted":"false"})
            verify.assert_not_called()
            self.assertFalse(pin.exists())

    def test_failed_revalidation_never_pins(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin = Path(tmp)/"pin.json"
            with patch.object(adapter.promotion,"plan_promotion",return_value=PLAN), \
                 patch.object(adapter.promotion,"revalidate_promotion",
                             side_effect=admission.AdmissionError("changed canonical")):
                with self.assertRaises(admission.AdmissionError):
                    adapter.select(None,None,lambda:A,pin)
            self.assertFalse(pin.exists())

    def test_fence_rejects_substituted_package_and_missing_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin = Path(tmp)/"pin.json"
            with self.assertRaises(FileNotFoundError):
                adapter.fence(None,None,lambda:A,pin,B,DIGEST)
            pin.write_text(json.dumps(PLAN))
            for sha,digest in ((A,DIGEST),(B,"sha256:"+"e"*64)):
                with self.assertRaises(admission.AdmissionError):
                    adapter.fence(None,None,lambda:A,pin,sha,digest)
            observe = lambda:A
            with patch.object(adapter.promotion,"revalidate_promotion") as verify:
                adapter.fence("reader","policy",observe,pin,B,DIGEST)
                verify.assert_called_once_with("reader","policy",PLAN,observe)

    def test_workflow_routes_and_fences_all_provider_writes(self):
        workflow = WORKFLOW.read_text()
        block = workflow.split("      - id: admit\n",1)[1]
        self.assertIn('if [[ "$PLAN_REASON" == "source-mismatch" ]]',block)
        self.assertIn("tactical_promotion_publish.py select",block)
        self.assertIn("proof = shared.admit",block)
        writes = block.split("      - if: steps.admit.outputs.admitted == 'true'",1)[1]
        self.assertNotIn("steps.decide.outputs.publish",writes)
        self.assertNotIn("steps.source.outputs.sha",writes)
        self.assertEqual(writes.count("tactical_promotion_publish.py fence"),2)
        self.assertLess(writes.index("tactical_promotion_publish.py fence"),
                        writes.index("tactical_pages_provision.py project"))
        self.assertLess(writes.rindex("tactical_promotion_publish.py fence"),
                        writes.index("wrangler@"))
        self.assertIn('release-verify "$SOURCE_SHA"',writes)
        self.assertNotIn("continue-on-error",block.split("name: Observe composite canonical metadata (advisory only)",1)[0])

if __name__ == "__main__":
    unittest.main()
