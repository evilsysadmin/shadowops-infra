"""Hash-only GitHub receipt provenance/recovery, no network or secrets."""
import copy
import datetime as dt
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import project_registered_backend_journal as journal
import staging_dispatch as dispatch

PROJECT="tactics-of-matthias"
INFRA="a"*40
SOURCE="b"*40
REQUEST="321"
RUN="654"
ISSUE="1255"
PREFIX="repos/"+dispatch.REPO
URL="https://api.github.com/"+PREFIX+"/issues/"+ISSUE
COMMENT=PREFIX+"/issues/"+ISSUE+"/comments"
TUNNEL="12345678-1234-1234-1234-123456789abc"
SECRET="ocid1.vaultsecret.oc1.eu-frankfurt-1.fixture"
BOT={"id":journal.BOT_ID,"login":journal.BOT,"type":"Bot"}
OWNER={"id":dispatch.OWNER_ID,"login":dispatch.OWNER,"type":"User"}
STAMP="2026-12-24T21:40:00Z"
START="2026-12-24T21:41:00Z"
POSTED="2026-12-24T21:41:30Z"
NOW=dt.datetime.fromisoformat("2026-12-24T21:42:00+00:00")
ENV={"GITHUB_REPOSITORY":dispatch.REPO,"GITHUB_REPOSITORY_ID":str(dispatch.REPO_ID),
     "GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1",
     "GITHUB_SHA":INFRA,"GITHUB_ACTOR":journal.BOT,"GITHUB_TRIGGERING_ACTOR":journal.BOT,
     "DISPATCH_ISSUE":ISSUE,"REQUEST_ID":REQUEST,"GITHUB_RUN_ID":RUN,"INFRA_SHA":INFRA,"SOURCE_SHA":SOURCE}


class Fake:
    def __init__(self):
        self.issue={"number":int(ISSUE),"user":OWNER,"author_association":"OWNER","state":"open"}
        self.original={"id":int(REQUEST),"issue_url":URL,"user":OWNER,"author_association":"OWNER",
                       "created_at":STAMP,"updated_at":STAMP,
                       "body":f"/shadowops staging backend-prepare {PROJECT} {INFRA} {SOURCE}"}
        self.run={"id":int(RUN),"event":"workflow_dispatch","path":journal.WORKFLOW,
                  "display_title":f"Registered backend prepare {PROJECT} {REQUEST}",
                  "head_branch":"main","head_sha":INFRA,"run_attempt":1,"actor":BOT,
                  "triggering_actor":BOT,"repository":{"id":dispatch.REPO_ID},
                  "head_repository":{"id":dispatch.REPO_ID},"created_at":START,"status":"in_progress"}
        self.comments=[self.original]
        self.calls=[]
        self.main=INFRA
        self.fail_post=False
        self.extra_pages=False
        self.runs={RUN:self.run}

    def call(self,*args):
        self.calls.append(args)
        if args==(PREFIX+"/issues/"+ISSUE,):return copy.deepcopy(self.issue)
        if args==(PREFIX+"/git/ref/heads/main",):return {"object":{"sha":self.main}}
        if len(args)==1 and args[0].startswith(PREFIX+"/actions/runs/"):
            return copy.deepcopy(self.runs[args[0].rsplit("/",1)[-1]])
        if len(args)==1 and args[0].startswith(PREFIX+"/issues/comments/"):
            cid=int(args[0].rsplit("/",1)[-1])
            return copy.deepcopy(next(c for c in self.comments if c["id"]==cid))
        if len(args)==1 and args[0].startswith(COMMENT+"?per_page=100&page="):
            page=int(args[0].rsplit("=",1)[-1])
            return copy.deepcopy(self.comments[(page-1)*100:page*100])
        if args[:4]==("--method","POST",COMMENT,"-f"):
            new={"id":1000+len(self.comments),"body":args[4].removeprefix("body="),"issue_url":URL,
                 "user":BOT,"created_at":POSTED,"updated_at":POSTED,
                 "performed_via_github_app":{"slug":"github-actions"}}
            self.comments.append(new)
            if self.fail_post:raise RuntimeError("sensitive provider response")
            return copy.deepcopy(new)
        raise AssertionError(args)

    def writes(self):
        return [args for args in self.calls if args[0]=="--method"]


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.fake=Fake()
        self.fence=Mock()
        self.j=journal.Journal(PROJECT,ENV,call=self.fake.call,now=lambda:NOW)

    def test_hash_only_create_two_receipts_and_idempotent_replay(self):
        self.assertEqual(self.j.lookup(),{})
        self.j.record("tunnel",TUNNEL,fence=self.fence)
        self.j.record("vault",SECRET,fence=self.fence)
        self.j.record("tunnel",TUNNEL,fence=self.fence)
        self.assertEqual(self.j.lookup(),{"tunnel":journal.resource_hash(PROJECT,"tunnel",TUNNEL),
                                         "vault":journal.resource_hash(PROJECT,"vault",SECRET)})
        self.assertEqual(len(self.fake.writes()),2)
        for write in self.fake.writes():
            self.assertNotIn(TUNNEL,str(write))
            self.assertNotIn(SECRET,str(write))
        with self.assertRaises(journal.JournalBlocked):
            self.j.record("tunnel","a2345678-1234-1234-1234-123456789abc",fence=self.fence)
        self.assertEqual(len(self.fake.writes()),2)

    def test_ambiguous_post_not_retried_and_fresh_start_recovers(self):
        self.fake.fail_post=True
        with self.assertRaises(journal.JournalBlocked) as exc:self.j.record("tunnel",TUNNEL,fence=self.fence)
        self.assertNotIn("sensitive",str(exc.exception))
        self.assertEqual(len(self.fake.writes()),1)
        self.assertEqual(self.j.lookup()["tunnel"],journal.resource_hash(PROJECT,"tunnel",TUNNEL))
        self.j.record("tunnel",TUNNEL,fence=self.fence)
        self.assertEqual(len(self.fake.writes()),1)

    def test_foreign_spoof_ignored_but_edited_duplicate_or_wrong_run_refused(self):
        self.j.record("tunnel",TUNNEL,fence=self.fence)
        actual=self.fake.comments[-1]
        forged=copy.deepcopy(actual);forged["id"]=2000;forged["user"]=OWNER
        self.fake.comments.append(forged)
        self.assertEqual(len(self.j.lookup()),1)
        actual["updated_at"]="2026-12-24T21:41:31Z"
        with self.assertRaises(journal.JournalBlocked):self.j.lookup()
        actual["updated_at"]=POSTED
        self.fake.run["display_title"]="Other job"
        with self.assertRaises(journal.JournalBlocked):self.j.lookup()
        self.fake.run["display_title"]=f"Registered backend prepare {PROJECT} {REQUEST}"
        self.fake.comments.append(dict(actual,id=2001))
        with self.assertRaises(journal.JournalBlocked):self.j.lookup()

    def test_historical_receipt_survives_unrelated_main_change(self):
        self.j.record("vault",SECRET,fence=self.fence)
        self.fake.run["status"]="completed"
        self.fake.main="c"*40
        self.assertEqual(self.j.lookup()["vault"],journal.resource_hash(PROJECT,"vault",SECRET))
        with self.assertRaises(journal.JournalBlocked):self.j.record("tunnel",TUNNEL,fence=self.fence)
        self.assertEqual(len(self.fake.writes()),1)

    def test_invalid_fence_and_untrusted_context_produce_zero_writes(self):
        self.fence.side_effect=RuntimeError("stale")
        with self.assertRaises(RuntimeError): self.j.record("tunnel",TUNNEL,fence=self.fence)
        self.assertEqual(self.fake.writes(),[])
        for changed in ({"GITHUB_ACTOR":"owner"},{"GITHUB_REF":"refs/heads/foo"},
                        {"GITHUB_RUN_ATTEMPT":"2"},{"SOURCE_SHA":"other"},{"GITHUB_RUN_ID":"1;id"}):
            with self.assertRaises(ValueError):
                journal.Journal(PROJECT,{**ENV,**changed},call=self.fake.call,now=lambda:NOW)
        self.fake.original["body"]=self.fake.original["body"].replace("backend-prepare","backend-plan")
        with self.assertRaises(journal.JournalBlocked):
            journal.Journal(PROJECT,ENV,call=self.fake.call,now=lambda:NOW)
        self.assertEqual(self.fake.writes(),[])

    def test_first_controller_historical_read_only_ledger_cannot_post(self):
        self.j.record("tunnel",TUNNEL,fence=self.fence)
        read=journal.Journal(PROJECT,{**ENV,"REQUEST_ID":"999","GITHUB_RUN_ID":"888"},call=self.fake.call,now=lambda:NOW,read_only=True)
        self.assertEqual(read.lookup(),{"tunnel":journal.resource_hash(PROJECT,"tunnel",TUNNEL)})
        with self.assertRaises(journal.JournalBlocked):read.record("vault",SECRET,fence=self.fence)
        self.assertEqual(len(self.fake.writes()),1)

    def test_bounded_pages_and_duplicate_page_rejected(self):
        for i in range(100):
            self.fake.comments.append({"id":2000+i,"user":OWNER,"body":"other"})
        with patch.object(journal,"MAX_PAGES",1):
            with self.assertRaises(journal.JournalBlocked):self.j.lookup()
        self.assertEqual(self.j.lookup(),{})
        self.fake.comments[-1]["id"]=self.fake.comments[0]["id"]
        with self.assertRaises(journal.JournalBlocked):self.j.lookup()


if __name__=="__main__":
    unittest.main()
