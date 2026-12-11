import sys
import unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import tactical_composite_receipt as receipt
A="a"*40
D="sha256:"+"b"*64
W="c"*64
I="d"*40
ID="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
TAG=receipt.composite.composite(A,D,W)
KW={"infra_sha":I,"run_id":"12","attempt":"1","source_run_id":"34","artifact_id":"56"}
def canonical(tag=TAG):
    return {"canonical_deployment":{"id":ID,"environment":"production",
        "is_skipped":False,"latest_stage":{"status":"success"},
        "deployment_trigger":{"type":"ad_hoc","metadata":{"branch":"main",
        "commit_dirty":False,"commit_hash":A,"commit_message":tag}}}}
class ReceiptTests(unittest.TestCase):
    def build(self,**kwargs):
        return receipt.build_receipt(None,Path("/unused"),A,D,**{**KW,**kwargs})
    def test_receipt_binds_verified_package_to_canonical_deployment(self):
        with patch.object(receipt.package,"verify",return_value={"files":{"_worker.js":{"sha256":W}}}) as verify, patch.object(receipt.publisher,"require_private",return_value=canonical()):
            result=self.build()
            verify.assert_called_once_with(Path("/unused"),A,D)
        self.assertEqual(result["canonical"],{"deployment_id":ID,"tag":TAG})
        self.assertEqual(result["worker_sha256"],W)
        self.assertEqual(result["source_artifact_digest"],D)
        self.assertEqual(result["infra_sha"],I)
        self.assertEqual(result["infra_run_id"],12)
        self.assertEqual(result["source_artifact_id"],56)
        self.assertEqual(result["authority"],"publisher-receipt-not-runtime-attestation")
    def test_wrong_tag_and_package_fail_without_receipt(self):
        with patch.object(receipt.package,"verify",return_value={"files":{"_worker.js":{"sha256":W}}}), patch.object(receipt.publisher,"require_private",return_value=canonical(receipt.composite.composite(A,D,"e"*64))):
            with self.assertRaises(ValueError):
                self.build()
        with patch.object(receipt.package,"verify",side_effect=ValueError("tamper")):
            with self.assertRaises(ValueError):
                self.build()
    def test_invalid_run_identifiers_rejected(self):
        for kwargs in ({"run_id":"0"},{"attempt":"-1"},{"artifact_id":"x"},{"infra_sha":"bad"}):
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):
                self.build(**kwargs)
    def test_workflow_receipt_follows_publish_and_authoritative_checks(self):
        text=(ROOT/".github/workflows/tactical-staging.yml").read_text()
        block=text.split("name: Record verified publisher composite receipt",1)[1]
        self.assertLess(text.index('release-verify "$SOURCE_SHA"'),text.index("name: Record verified publisher composite receipt"))
        self.assertIn("steps.admit.outputs.run_id",block)
        self.assertIn("steps.admit.outputs.artifact_id",block)
        self.assertIn("tactical-composite-receipt.json",block)
        self.assertIn("retention-days: 7",block)
        self.assertNotIn("GITHUB_OUTPUT",block)
        self.assertNotIn("wrangler",block)
if __name__=="__main__":
    unittest.main()
