import copy
import unittest
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import portal_auto_admission as auto

SHA="1"*40
MAIN="2"*40
REPO={"full_name":auto.admission.REPO}
RUN={"id":12345,"run_attempt":1,"head_sha":SHA,"head_branch":"main",
     "head_repository":REPO,"repository":REPO,"workflow_id":auto.WORKFLOW_ID,
     "path":auto.WORKFLOW_PATH,"event":"push","status":"completed","conclusion":"success"}

class Tests(unittest.TestCase):
    def setUp(self):
        self.event={"action":"completed","repository":REPO,"workflow_run":copy.deepcopy(RUN)}
        self.run=copy.deepcopy(RUN)
        self.jobs=[{"name":name,"run_id":12345,"run_attempt":1,"head_sha":SHA,
                    "status":"completed","conclusion":"success"} for name in sorted(auto.JOBS)]
        self.current=SHA
        self.compare={"status":"ahead","total_commits":1,"files":[{"filename":"docs/other.md"}]}
        self.count=None
        self.calls=[]
    def api(self,path):
        self.calls.append(path)
        if path.endswith("/runs/12345"):return self.run
        if path.endswith("/attempts/1/jobs?per_page=100"):
            return {"total_count":len(self.jobs) if self.count is None else self.count,"jobs":self.jobs}
        if path.endswith("/commits/main"):return {"sha":self.current}
        if "/compare/" in path:return self.compare
        self.fail(path)
    def inspect(self):
        return auto.inspect(self.event,api=self.api)
    def test_exact_main_ci_receipt_observed_without_publication(self):
        result=self.inspect()
        self.assertEqual(result["source_sha"],SHA)
        self.assertEqual(result["required_jobs"],2)
        self.assertEqual(result["writes"],0)
        self.assertFalse(result["publication_authorized"])
    def test_unrelated_main_advance_retains_exact_source(self):
        self.current=MAIN
        self.assertEqual(self.inspect()["source_fence"],"unrelated-infra-only")
        self.compare["files"]=[{"filename":"portal/src/main.js"}]
        with self.assertRaisesRegex(auto.SignalBlocked,"source-superseded"):
            self.inspect()
    def test_event_fail_closed_before_api(self):
        for key,value in (("event","pull_request"),("head_branch","feature"),
                          ("head_repository",{"full_name":"fork/shadowops-infra"}),
                          ("workflow_id",9),("path","other.yml"),("conclusion","failure"),
                          ("status","in_progress"),("id",True),("head_sha","main")):
            with self.subTest(key=key):
                self.event["workflow_run"]={**RUN,key:value}
                with self.assertRaises(auto.SignalBlocked):self.inspect()
        self.assertEqual(self.calls,[])
    def test_api_run_must_match_exact_attempt_and_source(self):
        for key,val in (("run_attempt",2),("head_sha",MAIN),("workflow_id",99)):
            self.run={**RUN,key:val}
            with self.assertRaises(auto.SignalBlocked):self.inspect()
    def test_required_jobs_cannot_be_missing_failed_skipped_or_duplicate(self):
        original=copy.deepcopy(self.jobs)
        for jobs in (original[:1],original+[original[0]],
                     [{**original[0],"conclusion":"skipped"},original[1]],
                     [{**original[0],"head_sha":MAIN},original[1]],
                     [{**original[0],"run_attempt":2},original[1]]):
            self.jobs=jobs
            with self.assertRaises(auto.SignalBlocked):self.inspect()
        self.jobs=original;self.count=3
        with self.assertRaisesRegex(auto.SignalBlocked,"jobs-incomplete"):self.inspect()
    def test_relevant_rename_or_ambiguous_compare_fail_closed(self):
        self.current=MAIN
        self.compare["files"]=[{"filename":"docs/other.md","previous_filename":"scripts/portal_auto_admission.py"}]
        with self.assertRaisesRegex(auto.SignalBlocked,"source-superseded"):self.inspect()
        self.compare["status"]="diverged"
        with self.assertRaisesRegex(auto.SignalBlocked,"source-superseded"):self.inspect()

if __name__=="__main__":unittest.main()
