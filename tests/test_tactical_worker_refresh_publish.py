import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import tactical_worker_refresh_publish as publish
from project_release_admission import AdmissionError
A="a"*40
D="sha256:"+"b"*64
OLD="c"*64
NEW="d"*64
ID="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
NEXT_ID="bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"
PROOF={"source_sha":A,"artifact_digest":D,"run_id":34,"artifact_id":56}
CANONICAL={"deployment_id":ID,"tag":publish.composite.composite(A,D,OLD)}
PLAN={"status":"worker-refresh-eligible","source_sha":A,"canonical":CANONICAL,
      "proof":PROOF,"previous_worker":OLD,"reviewed_worker":NEW,
      "target_tag":publish.composite.composite(A,D,NEW),
      "archive":"not-verified","publish_authorized":False}
def project(tag=CANONICAL["tag"],identifier=ID):
    return {"canonical_deployment":{"id":identifier,"environment":"production",
        "is_skipped":False,"latest_stage":{"status":"success"},
        "deployment_trigger":{"type":"ad_hoc","metadata":{"branch":"main",
        "commit_dirty":False,"commit_hash":A,"commit_message":tag}}},
        "deployment_configs":{"production":{"env_vars":{publish.publisher.KEY:{"type":"secret_text"}}},
                              "preview":{"env_vars":{}}}}
class WorkerRefreshPublisherTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.pin=Path(self.temp.name)/"pin.json"
        self.infra=Mock()
        self.infra.get.return_value={"sha":"e"*40}
        self.admit=patch.object(publish.admission,"admit",return_value=PROOF).start()
        self.discover=patch.object(publish.discovery,"discover",return_value={
            "status":"receipt-validated","previous_worker":OLD,"run_id":12,"attempt":1}).start()
        self.plan=patch.object(publish.refresh,"plan_refresh",return_value=PLAN).start()
        self.receipt=patch.object(publish.consumer,"validate_receipt",return_value=OLD).start()
        self.revalidate=patch.object(publish.refresh,"revalidate_refresh",return_value=PLAN).start()
        self.addCleanup(patch.stopall)
    def select(self,observe=project):
        return publish.select(self.infra,None,None,observe,self.pin,A,NEW)
    def test_select_pins_same_source_only_after_receipt_and_plan_revalidated(self):
        self.assertEqual(self.select(),{"admitted":"true","promotion":"refresh",**PROOF})
        self.assertEqual(json.loads(self.pin.read_text()),PLAN)
        self.assertEqual(self.receipt.call_args.kwargs["canonical"],CANONICAL)
        self.assertEqual(self.receipt.call_args.kwargs["source_proof"],PROOF)
        self.revalidate.assert_called_once()
        with self.assertRaises(FileExistsError):
            self.select()
    def test_current_match_or_missing_receipt_never_pins(self):
        self.assertEqual(self.select(lambda:project(PLAN["target_tag"])),{"admitted":"false"})
        self.discover.assert_not_called()
        self.discover.return_value={"status":"receipt-not-found"}
        self.assertEqual(self.select(),{"admitted":"false"})
        self.assertFalse(self.pin.exists())
    def test_canonical_replacement_and_receipt_change_never_pin(self):
        self.plan.return_value={**PLAN,"canonical":{**CANONICAL,"deployment_id":NEXT_ID}}
        with self.assertRaises(AdmissionError):
            self.select()
        self.plan.return_value=PLAN
        self.receipt.return_value="f"*64
        with self.assertRaises(AdmissionError):
            self.select()
        self.assertFalse(self.pin.exists())
    def test_fence_requires_pinned_same_artifact_and_reviewed_worker(self):
        with self.assertRaises(AdmissionError):
            publish.fence(None,None,project,self.pin,A,D,NEW)
        self.select()
        for sha,digest,worker in (("f"*40,D,NEW),(A,"sha256:"+"f"*64,NEW),(A,D,OLD)):
            with self.assertRaises(AdmissionError):
                publish.fence(None,None,project,self.pin,sha,digest,worker)
        self.revalidate.reset_mock()
        publish.fence(None,None,project,self.pin,A,D,NEW)
        self.revalidate.assert_called_once_with(None,None,project,PLAN,NEW)
    def test_confirm_requires_new_canonical_id_and_target_tag(self):
        self.select()
        for observe in (project,lambda:project(PLAN["target_tag"])):
            with self.assertRaises(AdmissionError):
                publish.confirm(observe,self.pin,A,D,NEW,sleep=lambda _:None)
        publish.confirm(lambda:project(PLAN["target_tag"],NEXT_ID),self.pin,A,D,NEW,sleep=lambda _:None)
    def test_existing_owned_private_binding_metadata_required(self):
        row=project()
        with patch.object(publish.adapter,"canonical_identity",return_value=(A,ID)), patch.object(publish.publisher,"require_private",return_value=row):
            self.assertIs(publish.owned_project(None,A),row)
            row["deployment_configs"]["production"]["env_vars"]={}
            with self.assertRaises(AdmissionError):
                publish.owned_project(None,A)
    def test_workflow_refresh_is_fenced_and_skips_configuration_writes(self):
        workflow=(Path(__file__).resolve().parents[1]/".github/workflows/tactical-staging.yml").read_text()
        block=workflow.split("      - id: admit\n",1)[1]
        self.assertIn("steps.composite_current.outcome == 'failure'",block)
        self.assertIn('if [[ "$PLAN_REASON" == "current" ]]',block)
        self.assertEqual(block.count("tactical_worker_refresh_publish.py fence"),2)
        for command in ("tactical_pages_provision.py project","tactical_staging_publish.py bind","tactical_staging_publish.py domain"):
            self.assertIn('if [[ "$PROMOTION" == "false" ]]; then\n            python3 scripts/'+command,block)
        self.assertEqual(block.count("true|refresh|relay) python3 scripts/tactical_staging_publish.py existing-ready"), 2)
        self.assertIn("continue-on-error: ${{ steps.admit.outputs.promotion != 'refresh' }}",block)
        self.assertIn("tactical_worker_refresh_publish.py confirm",block)
        self.assertLess(block.rindex("tactical_worker_refresh_publish.py fence"),block.index("project_pages_publish.py tactical-staging"))
        self.assertEqual(block.count("project_pages_publish.py tactical-staging"),1)
if __name__=="__main__":
    unittest.main()
