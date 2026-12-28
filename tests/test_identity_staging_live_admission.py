import copy
import subprocess
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import identity_staging_live_admission as a
import staging_dispatch as d

SOURCE="a"*40; INFRA="b"*40; MAIN="c"*40; OLD="d"*40
DIGEST="sha256:"+"e"*64; OLD_DIGEST="sha256:"+"f"*64
OWNER={"id":d.OWNER_ID,"login":d.OWNER,"type":"User"}
BOT={"id":41898282,"login":"github-actions[bot]"}
ENV={"DISPATCH_ISSUE":"123"}

class Tests(unittest.TestCase):
    def setUp(self):
        self.live={"service":"shadowops-identity","environment":"staging","source_sha":SOURCE}
        self.run={"id":456,"display_title":"Identity staging upgrade 789","path":a.WORKFLOW,
                  "event":"workflow_dispatch","head_branch":"main","run_attempt":1,"status":"completed",
                  "conclusion":"success","repository":{"id":d.REPO_ID},"head_repository":{"id":d.REPO_ID},
                  "actor":BOT,"triggering_actor":BOT,"head_sha":INFRA,
                  "created_at":"2026-12-27T16:19:19Z","updated_at":"2026-12-27T16:22:50Z"}
        self.comment={"id":789,"author_association":"OWNER","user":OWNER,
                      "issue_url":f"https://api.github.com/repos/{d.REPO}/issues/123",
                      "created_at":"2026-12-27T16:19:04Z","updated_at":"2026-12-27T16:19:04Z",
                      "body":f"/shadowops staging identity-upgrade {INFRA} {OLD} {OLD_DIGEST} {SOURCE} {DIGEST}"}
        self.jobs=[{"name":"contracts","status":"completed","conclusion":"success","run_id":456},
                   {"name":"upgrade","status":"completed","conclusion":"success","run_id":456,
                    "steps":[{"name":a.STEP,"status":"completed","conclusion":"success"}]}]
        self.issue={"number":123,"state":"open","author_association":"OWNER","user":OWNER}
        self.attest=Mock();self.read=Mock(return_value=self.live)
    def api(self,path):
        if path.endswith("/issues/123"):return self.issue
        if path.endswith("/git/ref/heads/main"):return {"object":{"sha":MAIN}}
        if "/compare/" in path:
            sha=path.split("/compare/")[1].split("...")[0]
            return {"status":"ahead","behind_by":0,"ahead_by":1,"base_commit":{"sha":sha},"merge_base_commit":{"sha":sha}}
        if "/workflows/" in path:return {"workflow_runs":[self.run],"total_count":1}
        if "/attempts/1/jobs" in path:return {"jobs":self.jobs,"total_count":len(self.jobs)}
        if path.endswith("/issues/comments/789"):return self.comment
        raise AssertionError(path)
    def verify(self):return a.resolve(ENV,api=self.api,read=self.read,attest=self.attest)
    def test_exact_live_owner_receipt_and_digest(self):
        self.assertEqual(self.verify(),{"source_sha":SOURCE,"digest":DIGEST,"upgrade_run":456})
        self.attest.assert_called_once_with(SOURCE,DIGEST);self.assertEqual(self.read.call_count,2)
    def test_mismatch_and_skipped_never_attest(self):
        for state in ({"conclusion":"skipped"},{"conclusion":"failure"},{"steps":[]},{"run_id":999}):
            original=copy.deepcopy(self.jobs);self.jobs[1].update(state)
            with self.assertRaises(a.Blocked):self.verify()
            self.jobs=original
        self.live["source_sha"]="1"*40
        with self.assertRaises(a.Blocked):self.verify()
        self.attest.assert_not_called()
    def test_owner_edit_and_wrong_metadata_refused(self):
        for state in ({"author_association":"MEMBER"},{"updated_at":"2026-12-27T16:20:00Z"},{"issue_url":"https://foreign.invalid"},{"body":self.comment["body"]+" extra"}):
            original=dict(self.comment);self.comment.update(state)
            with self.assertRaises(a.Blocked):self.verify()
            self.comment=original
        self.run["actor"]={"login":"github-actions[bot]","id":123}
        with self.assertRaises(a.Blocked):self.verify()
        self.attest.assert_not_called()
    def test_attestation_failure_or_live_advance_blocks(self):
        self.attest.side_effect=subprocess.CalledProcessError(1,"gh")
        with self.assertRaises(subprocess.CalledProcessError):self.verify()
        self.attest.side_effect=None
        self.read.side_effect=[self.live,{**self.live,"source_sha":"1"*40}]
        with self.assertRaises(a.Blocked):self.verify()
    def test_attestation_uses_immutable_digest_and_source_constraints(self):
        with patch.object(a.subprocess,"run") as call:
            a.verify_attestation(SOURCE,DIGEST)
            args=call.call_args.args[0]
            self.assertIn("oci://ghcr.io/evilsysadmin/shadowops-identity@"+DIGEST,args)
            self.assertIn(a.SIGNER,args);self.assertIn("refs/heads/main",args);self.assertIn(SOURCE,args)
            self.assertTrue(call.call_args.kwargs["check"])
