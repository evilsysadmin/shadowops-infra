import hashlib
from pathlib import Path
import tempfile
import unittest
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import portal_protected_update as update
import portal_protected_cutover as cutover
import portal_staging_receipt as receipt

SRC="2"*40
OLD="1"*40
ISSUER="3"*40
OLD_ID="11111111-1111-4111-8111-111111111111"
NEW_ID="22222222-2222-4222-8222-222222222222"
OLD_MSG="PORTAL_PROTECTED sha256:"+"a"*64
ENV={"PORTAL_TEST_USERNAME":"portal_e2e","PORTAL_TEST_PASSWORD":"fixture-password-long"}

class Session:
    def __init__(self):self.calls=[]
    def login(self,*args):self.calls.append("login")
    def issue(self):self.calls.append("issue");return "token","subject"
    def logout(self):self.calls.append("logout")

class Provider:
    account="a"*32
    def __init__(self,fixture):
        self.fixture=fixture
    def request(self,method,path):
        self.fixture.posts.append((method,path))
        self.fixture.current=self.fixture.previous
        return 200,{"id":OLD_ID}

class UpdateTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        (self.root/"release.json").write_bytes(b"candidate")
        self.msg="PORTAL_PROTECTED sha256:"+hashlib.sha256(b"candidate").hexdigest()
        self.policy={"fail_closed":True}
        self.previous=((OLD,OLD_ID),OLD_MSG,True,self.policy)
        self.forward=((SRC,NEW_ID),self.msg,True,self.policy)
        self.current=self.previous
        self.reader=Provider(self);self.writer=Provider(self)
        self.session=Session();self.posts=[];self.uploads=[];self.observations=[];self.fences=[]
        self.receipts=0
    def snapshot(self,reader):return self.current
    def fence(self,source):self.fences.append(source)
    def observe(self,sha,message,*args):
        self.observations.append((sha,message))
        return {"sha":sha,"manifest_sha256":message.removeprefix("PORTAL_PROTECTED sha256:"),
                "guest_checks":53,"authenticated_checks":14,"index_sha256":"b"*64}
    def upload(self,candidate,sha,message,*,env):
        self.uploads.append((candidate,sha,message));self.current=self.forward
    def wait(self,reader,sha,message,previous):
        self.assertEqual(previous,self.previous[0])
        return self.current[0],self.current[2],self.current[3]
    def verify(self,*args,**kwargs):self.receipts+=1;return 53,14
    def restore(self,reader,writer,previous,forward,session):
        return update.rollback(reader,writer,previous,forward,session,
             snapshot=self.snapshot,observe=self.observe,sleep=lambda _:None)
    def execute(self,**kwargs):
        config=dict(env=ENV,candidate=self.root,source=SRC,issuer=ISSUER,previous_sha=OLD,
                    previous_message=OLD_MSG,session=self.session,fence=self.fence,
                    identity_ready=lambda _:None,snapshot=self.snapshot,seal=lambda *_:{"files":{}},
                    upload=self.upload,wait_page=self.wait,observe=self.observe,
                    verify_candidate=self.verify,restore=self.restore)
        config.update(kwargs)
        return update.execute(self.reader,self.writer,**config)
    def test_authenticated_manifest_convergence_does_not_repeat_upload(self):
        seen=[]
        def checked(*args,**kwargs):
            seen.append((kwargs["previous_digest"],kwargs["previous_index_digest"]))
            if len(seen)==1:
                raise receipt.AuthReceiptTransient("exact predecessor")
            return 14
        guests=[]
        def guest(m):
            guests.append(m)
            return 53
        def verify(manifest,candidate,session,**kwargs):
            return update.candidate_receipt(manifest,candidate,session,guest=guest,signed_in=checked,sleep=lambda _:None,**kwargs)
        result=self.execute(verify_candidate=verify)
        self.assertEqual(result["publication"],"uploaded")
        self.assertEqual(seen,[("a"*64,"b"*64),("a"*64,"b"*64)])
        self.assertEqual(len(guests),2)
        self.assertEqual(len(self.uploads),1)
        self.assertEqual(self.posts,[])

    def test_exact_predecessor_then_transient_503_converges_with_one_upload(self):
        attempts=[];delays=[];guests=[];checks=[]
        def checked(*args,**kwargs):
            attempts.append((kwargs["previous_digest"],kwargs["previous_index_digest"]))
            if len(attempts)==1:raise receipt.AuthReceiptTransient("exact predecessor index")
            if len(attempts)==2:raise receipt.AuthReceiptTransient("asset temporarily unavailable")
            return 14
        def guest(m):guests.append(m);return 53
        def verify(manifest,candidate,session,recheck,**kwargs):
            def fenced():checks.append(self.current);recheck()
            return update.candidate_receipt(manifest,candidate,session,guest=guest,signed_in=checked,
                       sleep=delays.append,recheck=fenced,**kwargs)
        result=self.execute(verify_candidate=verify)
        self.assertEqual(delays,[5,10]);self.assertEqual(checks,[self.forward,self.forward])
        self.assertEqual(len(guests),3);self.assertEqual(len(attempts),3)
        self.assertEqual(attempts,[("a"*64,"b"*64)]*3)
        self.assertEqual(result["publication"],"uploaded")
        self.assertEqual(len(self.uploads),1);self.assertEqual(self.posts,[])
        self.assertEqual(self.session.calls[-1],"logout")

    def test_hard_mismatch_after_transient_never_retries(self):
        attempts=[];delays=[]
        def checked(*args,**kwargs):
            attempts.append(1)
            if len(attempts)==1:raise receipt.AuthReceiptTransient("fixture")
            raise receipt.ReceiptBlocked("unexpected asset digest")
        def verify(manifest,candidate,session,**kwargs):
            return update.candidate_receipt(manifest,candidate,session,guest=lambda _:53,
                        signed_in=checked,sleep=delays.append,**kwargs)
        with self.assertRaisesRegex(update.UpdateBlocked,"protected-rollback-verified"):
            self.execute(verify_candidate=verify)
        self.assertEqual(attempts,[1,1]);self.assertEqual(delays,[5]);self.assertEqual(len(self.posts),1)

    def test_foreign_canonical_before_retry_prevents_extra_reads_and_rollback(self):
        attempts=[]
        def checked(*args,**kwargs):
            attempts.append(1)
            self.current=(("4"*40,"33333333-3333-4333-8333-333333333333"),"foreign",True,self.policy)
            raise receipt.AuthReceiptTransient("fixture")
        def verify(manifest,candidate,session,**kwargs):
            return update.candidate_receipt(manifest,candidate,session,guest=lambda _:53,
                        signed_in=checked,sleep=lambda _:None,**kwargs)
        with self.assertRaisesRegex(update.UpdateBlocked,"rollback-unverified"):
            self.execute(verify_candidate=verify)
        self.assertEqual(attempts,[1]);self.assertEqual(len(self.uploads),1);self.assertEqual(self.posts,[])

    def test_unanchored_prior_index_blocks_before_cloud_write(self):
        def bad(*args):
            result=self.observe(*args);result.pop("index_sha256");return result
        with self.assertRaisesRegex(update.UpdateBlocked,"predecessor-receipt"):
            self.execute(observe=bad)
        self.assertEqual(self.uploads,[])
        self.assertEqual(self.posts,[])

    def test_persistent_transient_still_rolls_back_after_two_read_retries(self):
        seen=[]
        def checked(*args,**kwargs):
            seen.append(1)
            raise receipt.AuthReceiptTransient("fixture")
        def verify(manifest,candidate,session,**kwargs):
            return update.candidate_receipt(manifest,candidate,session,
                guest=lambda _:53,signed_in=checked,sleep=lambda _:None,**kwargs)
        with self.assertRaisesRegex(update.UpdateBlocked,"protected-rollback-verified"):
            self.execute(verify_candidate=verify)
        self.assertEqual(len(seen),3)
        self.assertEqual(len(self.uploads),1)
        self.assertEqual(len(self.posts),1)
        self.assertEqual(self.current,self.previous)

    def test_update_preserves_binding_and_proves_remote_bytes(self):
        result=self.execute()
        self.assertEqual(result["publication"],"uploaded")
        self.assertEqual(result["synthetic_logout"],"verified")
        self.assertEqual(result["sha"],SRC)
        self.assertEqual(self.observations,[(OLD,OLD_MSG)])
        self.assertEqual(len(self.uploads),1)
        self.assertEqual(self.posts,[])
        self.assertEqual(self.session.calls[-1],"logout")
    def test_already_exact_candidate_is_read_only(self):
        self.current=self.forward
        result=self.execute()
        self.assertEqual(result["publication"],"already-current")
        self.assertEqual(self.uploads,[])
        self.assertEqual(self.posts,[])
        self.assertEqual(self.receipts,1)
    def test_prior_receipt_failure_makes_no_cloud_write(self):
        def bad(*args):raise receipt.ReceiptBlocked("fixture")
        with self.assertRaises(receipt.ReceiptBlocked):self.execute(observe=bad)
        self.assertEqual(self.uploads,[])
        self.assertEqual(self.posts,[])
        self.assertEqual(self.session.calls[-1],"logout")
    def test_superseded_source_before_upload(self):
        def fence(source):
            self.fence(source)
            if len(self.fences)>1:raise update.UpdateBlocked("source-superseded")
        with self.assertRaisesRegex(update.UpdateBlocked,"source-superseded"):self.execute(fence=fence)
        self.assertEqual(self.uploads,[])
    def test_ambiguous_upload_ack_verified_without_second_upload(self):
        def upload(*args,**kw):
            self.upload(*args,**kw)
            raise cutover.CutoverBlocked("Pages upload outcome uncertain; inspect before retry")
        result=self.execute(upload=upload)
        self.assertEqual(result["publication"],"uploaded")
        self.assertEqual(len(self.uploads),1)
    def test_unknown_upload_outcome_no_retry_or_rollback(self):
        def upload(*args,**kw):
            self.uploads.append("attempt")
            raise cutover.CutoverBlocked("uncertain")
        def wait(*args):raise cutover.CutoverBlocked("unverified")
        with self.assertRaisesRegex(update.UpdateBlocked,"upload-outcome-unverified"):
            self.execute(upload=upload,wait_page=wait)
        self.assertEqual(self.uploads,["attempt"])
        self.assertEqual(self.posts,[])
    def test_failed_candidate_receipt_rolls_back_exact_verified_prior(self):
        def bad(*args,**kwargs):raise receipt.ReceiptBlocked("fixture")
        with self.assertRaisesRegex(update.UpdateBlocked,"protected-rollback-verified"):
            self.execute(verify_candidate=bad)
        self.assertEqual(self.current,self.previous)
        self.assertEqual(len(self.posts),1)
        self.assertEqual(self.posts[0][0],"POST")
        self.assertTrue(self.posts[0][1].endswith("/"+OLD_ID+"/rollback"))
        self.assertEqual(self.observations,[(OLD,OLD_MSG),(OLD,OLD_MSG)])
    def test_foreign_canonical_after_upload_never_rolled_back(self):
        def bad(*args,**kwargs):
            self.current=(("4"*40,"33333333-3333-4333-8333-333333333333"),"foreign",True,self.policy)
            raise receipt.ReceiptBlocked("fixture")
        with self.assertRaisesRegex(update.UpdateBlocked,"rollback-unverified"):
            self.execute(verify_candidate=bad)
        self.assertEqual(self.posts,[])
    def test_rollback_ambiguous_post_is_not_replayed(self):
        self.current=self.forward
        def post(method,path):
            self.posts.append((method,path));self.current=self.previous
            raise TimeoutError()
        self.writer.request=post
        result=self.restore(self.reader,self.writer,self.previous,self.forward,self.session)
        self.assertEqual(result["sha"],OLD)
        self.assertEqual(len(self.posts),1)
    def test_rollback_receipt_unverified_never_succeeds(self):
        self.current=self.forward
        def bad(*args):raise receipt.ReceiptBlocked("fixture")
        with self.assertRaisesRegex(update.UpdateBlocked,"rollback-unverified"):
            update.rollback(self.reader,self.writer,self.previous,self.forward,self.session,
                snapshot=self.snapshot,observe=bad,sleep=lambda _:None)
        self.assertEqual(len(self.posts),1)
    def test_binding_and_wrong_predecessor_fail_before_login(self):
        for current in ((self.previous[0],OLD_MSG,False,self.policy),(self.previous[0],"holding",True,self.policy)):
            self.current=current
            with self.assertRaises(update.UpdateBlocked):self.execute()
        self.assertEqual(self.session.calls,[])
        self.assertEqual(self.uploads,[])
    def test_logout_failure_prevents_success_receipt_without_second_write(self):
        def bad():raise RuntimeError()
        self.session.logout=bad
        with self.assertRaisesRegex(update.UpdateBlocked,"synthetic-logout-unverified"):self.execute()
        self.assertEqual(len(self.uploads),1)
        self.assertEqual(self.posts,[])
    def test_rollback_read_only_snapshot_convergence_after_ambiguous_ack(self):
        self.current=self.forward
        calls=[]
        def snapshot(reader):
            calls.append(1)
            if len(calls)==2:raise TimeoutError()
            return self.current
        result=update.rollback(self.reader,self.writer,self.previous,self.forward,self.session,
            snapshot=snapshot,observe=self.observe,sleep=lambda _:None)
        self.assertEqual(result['sha'],OLD)
        self.assertEqual(len(self.posts),1)
    def test_explicit_manual_staging_dispatch_only(self):
        env={**ENV,"GITHUB_SHA":SRC,"PORTAL_IDENTITY_SHA":ISSUER,"PORTAL_PREVIOUS_SHA":OLD,
             "PORTAL_PREVIOUS_DIGEST_A":"a"*32,"PORTAL_PREVIOUS_DIGEST_B":"a"*32,
             "GITHUB_REPOSITORY":"evilsysadmin/shadowops-infra","GITHUB_EVENT_NAME":"workflow_dispatch",
             "GITHUB_REF":"refs/heads/main","GITHUB_RUN_ATTEMPT":"1","PORTAL_UPDATE_CONFIRM":update.CONFIRM,
             "REVIEWED_INFRA_SHA":SRC,"CLOUDFLARE_INVENTORY_READ_TOKEN":"read","CLOUDFLARE_API_TOKEN":"write"}
        self.assertEqual(update.require_context(env),(SRC,ISSUER,OLD,OLD_MSG))
        for key,val in (("GITHUB_REF","refs/heads/preview"),("GITHUB_EVENT_NAME","push"),
                        ("GITHUB_RUN_ATTEMPT","2"),("PORTAL_PREVIOUS_DIGEST_A","wrong"),
                        ("CLOUDFLARE_API_TOKEN","read")):
            with self.assertRaises(update.UpdateBlocked):update.require_context({**env,key:val})

if __name__=="__main__":unittest.main()
