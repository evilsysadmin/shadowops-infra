"""Offline writer gate: real receipt metadata, private create-only custody and replay."""
import copy
import io
import urllib.error
import datetime as dt
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace as NS

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import identity_staging_lifecycle_writer as w
import identity_staging_lifecycle_principals as p
import staging_dispatch as d
from test_identity_staging_lifecycle_principals import Store,TARGET,OLD,PROJECT,URIS

INFRA="a"*40
READER="b"*40
DIGEST="c"*64
STAMP="2026-12-25T00:50:00Z"
NOW=dt.datetime(2026,12,25,1,tzinfo=dt.timezone.utc)
OWNER={"id":d.OWNER_ID,"login":d.OWNER,"type":"User"}
BOT={"id":w.BOT_ID,"login":"github-actions[bot]","type":"Bot"}
REPO={"id":d.REPO_ID,"full_name":d.REPO}
ADMISSION=("123","1255",INFRA,READER,"456",DIGEST)
REFRESH="567"


def comment(number,body):
    return {"id":int(number),"user":OWNER,"author_association":"OWNER",
            "issue_url":"https://api.github.com/repos/"+d.REPO+"/issues/1255",
            "created_at":STAMP,"updated_at":STAMP,"body":body}


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.issue={"state":"open","number":1255,"user":OWNER,"author_association":"OWNER"}
        self.env={"GITHUB_REPOSITORY":d.REPO,"GITHUB_REPOSITORY_ID":str(d.REPO_ID),
                  "GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1",
                  "GITHUB_SHA":INFRA,"GITHUB_ACTOR":"github-actions[bot]","GITHUB_TRIGGERING_ACTOR":"github-actions[bot]",
                  "REQUEST_ID":"123","DISPATCH_ISSUE":"1255","INFRA_SHA":INFRA,
                  "READER_SHA":READER,"EVIDENCE_RUN":"456","BACKUP_SHA256":DIGEST,
                  "CONFIRM":w.CONFIRM,"CANDIDATE_ENABLED":"true"}
        self.owner=comment("123",f"/shadowops staging {w.ACTION} {INFRA} {READER} 456 {DIGEST}")
        self.refresh=comment(REFRESH,f"/shadowops staging identity-lifecycle-v3-refresh {READER} {READER}")
        self.run={"id":456,"display_title":"Identity lifecycle v3 refresh "+REFRESH,
            "path":w.WORKFLOW_PATH,"head_branch":"main","event":"workflow_dispatch",
            "status":"completed","conclusion":"success","run_attempt":1,"repository":REPO,
            "head_repository":REPO,"actor":BOT,"triggering_actor":BOT,"head_sha":READER,
            "created_at":"2026-12-25T00:51:00Z"}
        self.jobs={"total_count":2,"jobs":[
            {"id":789,"name":"contracts","status":"completed","conclusion":"success","run_attempt":1,"run_id":456,"head_sha":READER,"completed_at":"2026-12-25T00:52:00Z"},
            {"id":790,"name":"evidence","status":"completed","conclusion":"success","run_attempt":1,"run_id":456,"head_sha":READER,"completed_at":"2026-12-25T00:54:00Z"}]}
        self.receipt=f"2026-12-25T00:54:00.123Z STAGING_DISPATCH_LIFECYCLE_V3_VERIFIED request_id={REFRESH} infra_sha={READER} reader_sha={READER} mode=refresh backup_sha256={DIGEST}"
        self.log=Mock(return_value=self.receipt+"\n")
        self.sources=Mock()
    def proof(self):
        return w.verify_backup(ADMISSION,now=NOW,call=Mock(side_effect=[self.run,self.refresh,self.jobs]),
                             log=self.log,sources=self.sources)
    def test_exact_owner_and_verified_actual_receipt(self):
        self.assertEqual(w.admitted(self.env,now=NOW,call=Mock(side_effect=[self.issue,self.owner,{"object":{"sha":INFRA}}])),ADMISSION)
        self.assertEqual(self.proof(),{"run_id":"456","reader_sha":READER,"backup_sha256":DIGEST})
        self.log.assert_called_once_with(790)
    def test_edited_owner_or_stale_main_denied(self):
        for change in ({"body":self.owner["body"]+" extra"},{"updated_at":"2026-12-25T00:51:00Z"},{"author_association":"COLLABORATOR"}):
            with self.assertRaises(ValueError):
                w.admitted(self.env,now=NOW,call=Mock(side_effect=[self.issue,{**self.owner,**change}]))
        with self.assertRaises(ValueError):
            w.admitted(self.env,now=NOW,call=Mock(side_effect=[self.issue,self.owner,{"object":{"sha":"d"*40}}]))
    def test_rejects_nonreal_run_or_untrusted_log(self):
        original=copy.deepcopy(self.run)
        for key,value in (("actor",OWNER),("path","other.yml"),("run_attempt",2),("conclusion","failure"),("head_repository",{"id":99}),("event","pull_request")):
            self.run={**original,key:value}
            with self.assertRaises(ValueError):self.proof()
        self.run=original
        self.jobs["jobs"][1]["completed_at"]="2026-12-23T00:54:00Z"
        with self.assertRaises(ValueError):self.proof()
        self.jobs["jobs"][1]["completed_at"]="2026-12-25T00:54:00Z"
        for raw in (self.receipt+"\n"+self.receipt,self.receipt.replace(DIGEST,"d"*64),self.receipt.replace("mode=refresh","mode=verify"),"echo "+self.receipt):
            self.log.return_value=raw
            with self.assertRaises(ValueError):self.proof()
    def test_no_provider_before_receipt(self):
        factory=Mock()
        with self.assertRaises(ValueError):
            w.run({},Mock(),admit=lambda _:ADMISSION,proof=Mock(side_effect=ValueError()),factory=factory)
        factory.assert_not_called()


class LogTransportTests(unittest.TestCase):
    def response(self,body):
        response=io.BytesIO(body)
        response.status=200
        return response

    def redirect(self,location):
        return urllib.error.HTTPError("https://api.github.com/fixture",302,"Found",{"Location":location},io.BytesIO(b""))

    def test_signed_download_does_not_forward_github_token(self):
        token="ghs_"+"a"*40
        address="https://productionresults.blob.core.windows.net/logs/fixture?sig=private"
        opener=Mock()
        opener.open.side_effect=[self.redirect(address),self.response(b"receipt")]
        self.assertEqual(w.read_log(790,token=token,opener=opener),"receipt")
        first,second=[call.args[0] for call in opener.open.call_args_list]
        self.assertEqual(first.get_header("Authorization"),"Bearer "+token)
        self.assertEqual(second.full_url,address)
        self.assertIsNone(second.get_header("Authorization"))
        self.assertIsNone(second.get_header("Cookie"))

    def test_untrusted_or_oversized_download_rejected(self):
        token="ghs_"+"a"*40
        for address in ("http://productionresults.blob.core.windows.net/log", "https://evil.example/log",
                        "https://u:p@productionresults.blob.core.windows.net/log",
                        "https://productionresults.blob.core.windows.net:1234/log"):
            opener=Mock()
            opener.open.side_effect=self.redirect(address)
            with self.assertRaises(ValueError):w.read_log(790,token=token,opener=opener)
            opener.open.assert_called_once()
        opener=Mock()
        opener.open.return_value=self.response(b"x"*2_000_001)
        with self.assertRaises(ValueError):w.read_log(790,token=token,opener=opener)



class WriterTests(unittest.TestCase):
    def setUp(self):
        self.candidate=Store();self.writer=Store();self.candidate.bundle=p.make_bundle(TARGET,OLD)
        self.users={}
        for kind,row in self.candidate.bundle["credentials"].items():
            self.users[row["username"]]={"databaseName":"admin","groupId":PROJECT,"username":row["username"],
                "roles":[{"databaseName":"admin","roleName":p.ROLES[kind]}],
                "scopes":[{"name":TARGET["cluster"],"type":"CLUSTER"}],"labels":p.tags(self.candidate.bundle,kind)}
        self.client=NS(request=Mock(side_effect=self.request));self.old=["unchanged"]
        self.patch=patch.object(p,"binding",side_effect=lambda *a:(TARGET,OLD,list(self.old)))
        self.patch.start();self.addCleanup(self.patch.stop)
        self.post_fail=False
    def request(self,method,path,body=None,allow_missing=False):
        if method=="GET":return copy.deepcopy(self.users.get(path.rsplit("/",1)[-1]))
        self.assertEqual(method,"POST")
        row=self.writer.bundle["credentials"]["writer"]
        self.assertEqual(body["username"],row["username"])
        self.assertEqual(body["password"],row["password"])
        self.assertEqual(body["roles"],[{"databaseName":"admin","roleName":w.ROLE}])
        self.assertEqual(body["scopes"],[{"name":"Cluster0","type":"CLUSTER"}])
        self.assertNotIn(row["username"],self.users)
        self.users[row["username"]]={k:copy.deepcopy(v) for k,v in body.items() if k!="password"}
        if self.post_fail:raise RuntimeError("ambiguous create")
        return self.users[row["username"]]
    def ensure(self):
        return w.ensure(self.client,PROJECT,URIS,self.candidate,self.writer,fence=lambda:None,pause=lambda _:None)
    def test_one_private_writer_only_and_zero_write_replay(self):
        result=self.ensure()
        self.assertEqual(result["writes"],2)
        self.assertEqual(self.ensure()["writes"],0)
        self.assertEqual(self.writer.writes,1)
        self.assertEqual(self.candidate.writes,0)
        self.assertEqual(len(self.users),5)
        self.assertFalse(result["activation_authorized"])
        self.assertFalse(result["effective_privileges_verified"])
        self.assertFalse(result["account_mutation_authorized"])
        for value in self.writer.bundle["credentials"]["writer"].values():self.assertNotIn(value,str(result))
        self.assertNotIn("backup_key",self.writer.bundle)
        self.assertIn("tls=true",w.private_writer_uri(self.writer.bundle))
    def test_fail_closed_and_ambiguous_retry(self):
        self.post_fail=True
        with self.assertRaises(RuntimeError):self.ensure()
        self.post_fail=False
        self.assertEqual(self.ensure()["writes"],0)
        row=self.writer.bundle["credentials"]["writer"]
        self.users[row["username"]]["roles"]=[{"databaseName":"admin","roleName":"readWrite"}]
        with self.assertRaises(ValueError):self.ensure()
        self.assertEqual(self.writer.writes,1)
        self.assertEqual(len(self.users),5)
    def test_candidate_auth_metadata_drift_blocks_new_custody(self):
        row=self.candidate.bundle["credentials"]["backup_v3"]
        self.users[row["username"]]["scopes"]=[]
        with self.assertRaises(ValueError):self.ensure()
        self.assertIsNone(self.writer.bundle)
        self.assertEqual(len(self.users),4)
    def test_writer_bound_to_exact_candidate_bundle(self):
        self.ensure()
        self.candidate.bundle["backup_key"]=p.make_bundle(TARGET,OLD)["backup_key"]
        with self.assertRaises(ValueError):self.ensure()
        self.assertEqual(self.writer.writes,1)


if __name__=="__main__":unittest.main()
