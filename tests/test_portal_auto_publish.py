import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import portal_auto_publish as auto

OLD="1"*40
SRC="2"*40
DIFF="3"*40
MSG="PORTAL_PROTECTED sha256:"+"a"*64
ENV={"PORTAL_AUTO_SOURCE_SHA":SRC,"GITHUB_REPOSITORY":auto.admission.REPO,
     "GITHUB_EVENT_NAME":"workflow_run","GITHUB_REF":"refs/heads/main","GITHUB_RUN_ATTEMPT":"1"}
RECEIPT={"source_sha":SRC,"writes":0,"publication_authorized":False,"ci_run":10,"ci_attempt":1}

class Provider:
    account="a"*32

class Tests(unittest.TestCase):
    def setUp(self):
        self.current=((OLD,"deployment"),MSG,True,{"fail_closed":True})
        self.calls=[]
        self.compare={"status":"ahead","base_commit":{"sha":OLD},"merge_base_commit":{"sha":OLD}}
    def api(self,path):
        self.calls.append(path)
        return self.compare
    def test_workflow_uses_shared_lock_and_only_final_step_credentials(self):
        path=Path(__file__).resolve().parents[1]/".github/workflows/portal-auto-admission.yml"
        workflow=path.read_text()
        self.assertIn("group: shadowops-universe-staging-protected-policy",workflow)
        self.assertIn("cancel-in-progress: false",workflow)
        self.assertIn("environment: staging",workflow)
        self.assertIn("ref: ${{ needs.observe.outputs.source_sha }}",workflow)
        self.assertIn("PORTAL_AUTO_STAGING_DISABLED",workflow)
        before,after=workflow.split("- name: Publish only over exact verified protected predecessor")
        self.assertNotIn("secrets.",before)
        self.assertIn("secrets.CLOUDFLARE_API_TOKEN",after)
        self.assertNotIn("actions/upload-artifact",workflow)
        self.assertNotIn("actions/download-artifact",workflow)

    def test_exact_signal_and_checkout_only(self):
        self.assertEqual(auto.admit(ENV,{},SRC,inspect=lambda _:RECEIPT),RECEIPT)
        for key,val in (("PORTAL_AUTO_STAGING_DISABLED","true"),("GITHUB_EVENT_NAME","pull_request"),
                        ("GITHUB_RUN_ATTEMPT","2"),("GITHUB_REF","refs/heads/other"),
                        ("PORTAL_AUTO_SOURCE_SHA","main"),("GITHUB_REPOSITORY","fork/repo")):
            with self.subTest(key=key),self.assertRaises(auto.AutoBlocked):
                auto.admit({**ENV,key:val},{},SRC,inspect=lambda _:self.fail("never inspect"))
        with self.assertRaises(auto.AutoBlocked):
            auto.admit(ENV,{},DIFF,inspect=lambda _:self.fail("wrong checkout"))
        with self.assertRaisesRegex(auto.AutoBlocked,"signal-mismatch"):
            auto.admit(ENV,{},SRC,inspect=lambda _:{**RECEIPT,"source_sha":DIFF})
    def test_previous_ancestor_required(self):
        self.assertEqual(auto.prior(self.current,SRC,"b"*64,api=self.api),(OLD,MSG))
        for status in ("behind","diverged","identical"):
            self.compare["status"]=status
            with self.assertRaisesRegex(auto.AutoBlocked,"backward-or-foreign"):
                auto.prior(self.current,SRC,"b"*64,api=self.api)
        self.compare["status"]="ahead"
        self.compare["merge_base_commit"]["sha"]=DIFF
        with self.assertRaisesRegex(auto.AutoBlocked,"backward-or-foreign"):
            auto.prior(self.current,SRC,"b"*64,api=self.api)
    def test_same_source_requires_matching_digest_no_compare(self):
        current=((SRC,"id"),MSG,True,{})
        self.assertEqual(auto.prior(current,SRC,"a"*64,api=self.api),(SRC,MSG))
        with self.assertRaisesRegex(auto.AutoBlocked,"same-source-different"):
            auto.prior(current,SRC,"b"*64,api=self.api)
        self.assertEqual(self.calls,[])
    def test_only_exact_protected_predecessor(self):
        for current in (((OLD,"id"),"holding",True,{}),((OLD,"id"),MSG,False,{})):
            with self.assertRaisesRegex(auto.AutoBlocked,"unprotected-predecessor"):
                auto.prior(current,SRC,"b"*64,api=self.api)
        self.assertEqual(self.calls,[])
    def test_delegate_only_reviewed_shared_update(self):
        with tempfile.TemporaryDirectory() as tmp:
            candidate=Path(tmp);(candidate/"release.json").write_bytes(b"candidate")
            invoked=[]
            def execute(reader,writer,**kw):
                invoked.append(kw);return {"sha":SRC,"publication":"uploaded"}
            result=auto.publish(Provider(),Provider(),ENV,candidate,SRC,object(),
                snapshot=lambda _:self.current,seal=lambda *args:None,execute=execute,api=self.api,
                resolve_issuer=lambda env:{'source_sha':DIFF})
            self.assertEqual(result["sha"],SRC)
            self.assertEqual(len(invoked),1)
            self.assertEqual(invoked[0]["previous_sha"],OLD)
            self.assertEqual(invoked[0]["previous_message"],MSG)
            self.assertEqual(invoked[0]['issuer'],DIFF)
    def test_dynamic_signed_identity_and_redacted_block_reason(self):
        self.assertFalse(hasattr(auto,'IDENTITY_SHA'))
        mismatch=auto.identity.IdentityNotReady("Live Identity source revision differs")
        self.assertEqual(auto.blocked_reason(mismatch),"identity-source-mismatch")
        self.assertEqual(auto.blocked_reason(auto.identity.IdentityNotReady("untrusted response data")),"identity-prerequisite-blocked")
        self.assertEqual(auto.blocked_reason(ValueError("untrusted response data")),"shared-update-blocked")
        self.assertEqual(auto.blocked_reason(auto.update.UpdateBlocked("protected-rollback-verified")),"protected-rollback-verified")

    def test_wrong_digest_on_same_sha_cannot_invoke_shared_update(self):
        with tempfile.TemporaryDirectory() as tmp:
            candidate=Path(tmp);(candidate/"release.json").write_bytes(b"candidate")
            with self.assertRaisesRegex(auto.AutoBlocked,"same-source-different"):
                auto.publish(Provider(),Provider(),ENV,candidate,SRC,object(),
                    snapshot=lambda _:((SRC,"id"),MSG,True,{}),seal=lambda *args:None,
                    execute=lambda *a,**kw:self.fail("no writes"),api=self.api)

if __name__=="__main__":unittest.main()
