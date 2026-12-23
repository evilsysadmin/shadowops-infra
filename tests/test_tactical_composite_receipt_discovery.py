import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import tactical_composite_receipt_discovery as discovery
from project_release_admission import AdmissionError
A="a"*40
I="b"*40
W="c"*64
CANONICAL={"deployment_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","tag":"shadowops-release-v1:"+"d"*64}
PROOF={"source_sha":A,"artifact_digest":"sha256:"+"e"*64,"run_id":34,"artifact_id":56}
RUN={"id":12,"run_attempt":1,"path":discovery.consumer.WORKFLOW,"head_branch":"main",
     "status":"completed","conclusion":"success","event":"push"}
class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.infra=Mock()
        self.rows=[RUN]
        self.infra.get.side_effect=lambda path:{"sha":I} if path.endswith("/commits/main") else {"workflow_runs":self.rows}
        self.admit=patch.object(discovery.admission,"admit",return_value=PROOF).start()
        self.head=patch.object(discovery.admission,"current_sha",return_value=A).start()
        self.snapshot=patch.object(discovery.refresh,"snapshot",return_value=CANONICAL).start()
        self.validate=patch.object(discovery.consumer,"validate_receipt",return_value=W).start()
        self.addCleanup(patch.stopall)
    def discover(self):
        return discovery.discover(self.infra,None,None,lambda:{},A)
    def test_exact_receipt_validated_but_no_write_authority(self):
        self.assertEqual(self.discover(),{"status":"receipt-validated","run_id":12,"attempt":1,
                         "previous_worker":W,"checked":1,"publish_authorized":False})
    def test_invalid_receipts_never_grant_authority(self):
        self.validate.side_effect=AdmissionError("invalid")
        self.assertEqual(self.discover(),{"status":"receipt-not-found","checked":1,"publish_authorized":False})
        self.rows=[{**RUN,"event":"pull_request"}]
        self.assertEqual(self.discover()["checked"],0)
    def test_bounded_inventory_and_changed_source_or_canonical_block(self):
        self.rows=[RUN]*9
        with self.assertRaises(AdmissionError):
            self.discover()
        self.rows=[RUN]
        self.head.return_value="f"*40
        with self.assertRaises(AdmissionError):
            self.discover()
        self.head.return_value=A
        self.snapshot.side_effect=[CANONICAL,{**CANONICAL,"deployment_id":"other"}]
        with self.assertRaises(AdmissionError):
            self.discover()
    def test_explicit_canonical_audit_accepts_ancestor_but_not_divergence(self):
        from types import SimpleNamespace
        policy=SimpleNamespace(require_head_repository=True,require_artifact_run=True)
        self.head.return_value="f"*40
        with patch.object(discovery.admission,"_admit_evidence",return_value=PROOF) as proof, patch.object(discovery.consumer.promotion,"distance",return_value=3) as distance:
            result=discovery.discover(self.infra,None,policy,lambda:{},A,canonical_audit=True)
            self.assertEqual(result["status"],"receipt-validated")
            self.assertFalse(result["publish_authorized"])
            proof.assert_called_once_with(None,A,policy)
            self.admit.assert_not_called()
            self.assertEqual(distance.call_count,2)
            distance.return_value=None
            with self.assertRaises(AdmissionError):
                discovery.discover(self.infra,None,policy,lambda:{},A,canonical_audit=True)
    def test_canonical_audit_rechecks_lineage_and_deployment(self):
        from types import SimpleNamespace
        policy=SimpleNamespace(require_head_repository=True,require_artifact_run=True)
        with patch.object(discovery.admission,"_admit_evidence",return_value=PROOF), patch.object(discovery.consumer.promotion,"distance",side_effect=[3,None]):
            with self.assertRaises(AdmissionError):
                discovery.discover(self.infra,None,policy,lambda:{},A,canonical_audit=True)
        self.snapshot.side_effect=[CANONICAL,{**CANONICAL,"deployment_id":"other"}]
        with patch.object(discovery.admission,"_admit_evidence",return_value=PROOF), patch.object(discovery.consumer.promotion,"distance",return_value=3):
            with self.assertRaises(AdmissionError):
                discovery.discover(self.infra,None,policy,lambda:{},A,canonical_audit=True)
    def test_fixed_read_routes_and_zip_budget(self):
        reader=discovery.InfraReader("test-token")
        with patch.object(reader,"_read",return_value=b'{"ok":true}') as read:
            self.assertEqual(reader.get(discovery.RUNS),{"ok":True})
            with self.assertRaises(AdmissionError):
                reader.get("/repos/other/repo/actions/runs")
            with self.assertRaises(AdmissionError):
                reader.download(0)
            reader.download(9)
            read.assert_called_with(discovery.PREFIX+"/actions/artifacts/9/zip",discovery.consumer.MAX_ZIP)
    def test_workflow_observation_outside_write_sequence(self):
        text=(Path(__file__).resolve().parents[1]/".github/workflows/tactical-staging.yml").read_text()
        block=text.split("name: Discover canonical publisher receipt (advisory only)",1)[1].split("      - id: admit",1)[0]
        self.assertIn("continue-on-error: true",block)
        self.assertIn("tactical_composite_receipt_discovery.py",block)
        self.assertIn("--canonical-audit",block)
        self.assertIn('"$MODE" == "verify"',block)
        self.assertNotIn("GITHUB_OUTPUT",block)
        self.assertNotIn("wrangler",block)
if __name__=="__main__":
    unittest.main()
