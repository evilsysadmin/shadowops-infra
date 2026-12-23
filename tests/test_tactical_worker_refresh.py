import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import tactical_worker_refresh as refresh
from project_release_admission import AdmissionError

A="a"*40
D="sha256:"+"b"*64
OLD="c"*64
NEW="d"*64
ID="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
NOW=datetime(2026,12,11,10,tzinfo=timezone.utc)
POLICY=SimpleNamespace(require_head_repository=True,require_artifact_run=True,
                       repository="evilsysadmin/tactical-shadowops",workflow="ci.yml")
PROOF={"source_sha":A,"artifact_digest":D,"artifact_id":3,"run_id":4}
def project(tag=None,identifier=ID):
    return {"canonical_deployment":{"id":identifier,"environment":"production",
        "is_skipped":False,"latest_stage":{"status":"success"},
        "deployment_trigger":{"type":"ad_hoc","metadata":{"branch":"main",
        "commit_dirty":False,"commit_hash":A,"commit_message":tag or refresh.composite.composite(A,D,OLD)}}}}
def reader(created="2026-12-11T09:00:00Z"):
    r=Mock()
    r.get.return_value={"id":4,"head_sha":A,"head_branch":"main","event":"push",
        "status":"completed","conclusion":"success","path":".github/workflows/ci.yml",
        "head_repository":{"full_name":POLICY.repository},"created_at":created}
    return r
class WorkerRefreshTests(unittest.TestCase):
    def setUp(self):
        self.admit=patch.object(refresh.admission,"admit",return_value=PROOF.copy()).start()
        self.head=patch.object(refresh.admission,"current_sha",return_value=A).start()
        self.addCleanup(patch.stopall)
    def plan(self,r=None,observe=project):
        return refresh.plan_refresh(r or reader(),POLICY,observe,A,OLD,NEW,now=NOW)
    def test_exact_same_artifact_and_new_worker_eligible_without_authority(self):
        plan=self.plan()
        self.assertEqual(plan["canonical"]["deployment_id"],ID)
        self.assertEqual(plan["target_tag"],refresh.composite.composite(A,D,NEW))
        self.assertFalse(plan["publish_authorized"])
        self.assertEqual(plan["archive"],"not-verified")
        self.assertEqual(refresh.revalidate_refresh(reader(),POLICY,project,plan,NEW,now=NOW),plan)
    def test_mismatch_unmarked_or_different_artifact_blocks(self):
        for tag in ("human message",refresh.composite.composite(A,"sha256:"+"e"*64,OLD),
                    refresh.composite.composite(A,D,NEW)):
            with self.subTest(tag=tag),self.assertRaises(AdmissionError):
                self.plan(observe=lambda:project(tag))
    def test_expired_future_or_untrusted_run_blocks(self):
        for created in ("2026-12-08T09:00:00Z","2026-12-12T09:00:00Z","bad"):
            with self.subTest(created=created),self.assertRaises(AdmissionError):
                self.plan(reader(created))
        r=reader()
        r.get.return_value["event"]="pull_request"
        with self.assertRaises(AdmissionError):
            self.plan(r)
    def test_canonical_replacement_even_with_same_tag_blocks(self):
        observe=Mock(side_effect=[project(),project(identifier="bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee")])
        with self.assertRaises(AdmissionError):
            self.plan(observe=observe)
        plan=self.plan()
        with self.assertRaises(AdmissionError):
            refresh.revalidate_refresh(reader(),POLICY,lambda:project(identifier="bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"),plan,NEW,now=NOW)
    def test_source_advancement_or_changed_proof_blocks(self):
        self.head.return_value="f"*40
        with self.assertRaises(AdmissionError):
            self.plan()
        self.head.return_value=A
        plan=self.plan()
        self.admit.return_value={**PROOF,"artifact_id":9}
        with self.assertRaises(AdmissionError):
            refresh.revalidate_refresh(reader(),POLICY,project,plan,NEW,now=NOW)
    def test_no_worker_change_or_changed_reviewed_digest_blocks(self):
        with self.assertRaises(AdmissionError):
            refresh.plan_refresh(reader(),POLICY,project,A,OLD,OLD,now=NOW)
        plan=self.plan()
        with self.assertRaises(AdmissionError):
            refresh.revalidate_refresh(reader(),POLICY,project,plan,"e"*64,now=NOW)
if __name__=="__main__":
    unittest.main()
