from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import portal_protected_cutover as cutover

SHA="a"*40
ISSUER="b"*40
OLD=( "c"*40,"11111111-1111-4111-8111-111111111111")
HELD={"manifest_sha256":"d"*64,"source_sha":SHA,"mode":"deny-only",
      "deployment_id":"22222222-2222-4222-8222-222222222222"}
NEW=(SHA,"33333333-3333-4333-8333-333333333333")
PROOF="soc1_"+"q"*43
REVIEW="sha256:"+"e"*64
PKG={"manifest_sha256":HELD["manifest_sha256"],"commit_message":"HOLD"}
ENV={"PORTAL_TEST_USERNAME":"portal_e2e","PORTAL_TEST_PASSWORD":"fixture-password"}
MANIFEST={"fixture":True}


class CutoverTests(unittest.TestCase):
    def execute(self, *, fail=None, bad_review=False, resume=False, resume_bound=False):
        calls=[]
        held={**HELD,"source_sha":OLD[0] if resume else SHA}
        client=SimpleNamespace(account="account")
        session=SimpleNamespace(login=lambda *_:calls.append("login"),
                                issue=lambda:("token","subject"),
                                logout=lambda:calls.append("logout"))
        if fail=="login":
            session.login=lambda *_:(_ for _ in ()).throw(ValueError("failed"))
        plan={"review_digest":"wrong" if bad_review else REVIEW,"policy_drift":False,
              "binding":"configured-unverified" if resume_bound else "absent"}
        def upload(path,sha,message,*,env):
            calls.append("holding" if message=="HOLD" else "protected")
        def wait(reader,sha,message,predecessor):
            calls.append("wait")
            if message=="HOLD":
                return (SHA,HELD["deployment_id"]),False,{}
            return NEW,True,{}
        def bind(*args,**kw):
            calls.append("binding")
            if fail=="binding":
                raise ValueError("failed")
        def guest(manifest):
            calls.append("guest")
            if fail=="guest":
                raise ValueError("failed")
            return 22
        def signed(*args):
            calls.append("auth")
            if fail=="auth":
                raise ValueError("failed")
            if fail=="transient-auth" and calls.count("auth")==1:
                raise cutover.receipt.AuthReceiptTransient("temporary")
            return 11
        def rollback(*args,**kwargs):
            calls.append("rollback")
            if fail=="rollback":
                raise ValueError("failed")
            return True
        def observe(*args):return held.copy()
        with tempfile.TemporaryDirectory() as d:
            candidate=Path(d)/"candidate";candidate.mkdir()
            (candidate/"release.json").write_text("{}")
            import hashlib
            forward="PORTAL_PROTECTED sha256:"+hashlib.sha256(b"{}").hexdigest()
            with patch.object(cutover.sealed,"verify",return_value=MANIFEST),\
                 patch.object(cutover.preflight,"owned_snapshot",return_value={"canonical_deployment":{}}),\
                 patch.object(cutover.preflight,"plan_snapshot",return_value=plan),\
                 patch.object(cutover.pages,"canonical_identity",return_value=OLD),\
                 patch.object(cutover.holding,"prepare",return_value=PKG),\
                 patch.object(cutover.holding,"canonical_holding",side_effect=[(OLD,{"bound":resume_bound}),((OLD[0],HELD["deployment_id"]),{"bound":resume_bound})]),\
                 patch.object(cutover,"snapshot",return_value=(NEW,forward,True,{})):
                try:
                    result=cutover.execute(client,client,env=ENV,candidate=candidate,directory=Path(d)/"holding",
                            source=SHA,issuer=ISSUER,reviewed=None if resume and not resume_bound else REVIEW,read_custody=lambda:PROOF,
                            session=session,source_fence=lambda _:None,identity_ready=lambda _:None,
                            upload_page=upload,wait_page=wait,holding_observe=observe,binding_apply=bind,
                            guest=guest,signed_in=signed,rollback=rollback,holding_sha=OLD[0] if resume else None,resume_bound=resume_bound)
                except (ValueError,RuntimeError) as exc:
                    return calls,exc
        return calls,result

    def test_exact_order_and_authenticated_receipt(self):
        calls,result=self.execute()
        self.assertEqual(calls,["login","holding","wait","binding","protected","wait","guest","auth","logout"])
        self.assertEqual(result["authenticated_checks"],11)
        self.assertEqual(result["sha"],SHA)
        self.assertNotIn(PROOF,str(result))
        self.assertEqual(result["historical_aliases"],"not-verified")
        self.assertEqual(result["synthetic_logout"],"verified")

    def test_resume_uses_existing_holding_without_reupload(self):
        calls,result=self.execute(resume=True)
        self.assertEqual(calls,["login","binding","protected","wait","guest","auth","logout"])
        self.assertEqual(result["authenticated_checks"],11)

    def test_bound_resume_never_rewrites_binding_or_holding(self):
        calls,result=self.execute(resume=True,resume_bound=True)
        self.assertEqual(calls,["login","protected","wait","guest","auth","logout"])
        self.assertEqual(result["authenticated_checks"],11)

    def test_transient_authenticated_asset_rechecks_without_second_upload(self):
        calls,result=self.execute(resume=True,resume_bound=True,fail="transient-auth")
        self.assertEqual(calls,["login","protected","wait","guest","auth","guest","auth","logout"])
        self.assertEqual(result["authenticated_checks"],11)

    def test_preflight_bad_review_and_login_do_not_publish(self):
        for case in (dict(bad_review=True),dict(fail="login")):
            calls,result=self.execute(**case)
            self.assertIsInstance(result,ValueError)
            self.assertNotIn("holding",calls)

    def test_failed_binding_or_guest_or_auth_rolls_back_only_to_holding(self):
        for phase in ("binding","guest","auth"):
            calls,result=self.execute(fail=phase)
            self.assertIn("deny-only rollback verified",str(result))
            self.assertEqual(calls.count("rollback"),1)
            self.assertEqual(calls[-1],"logout")
            if phase=="binding":
                self.assertNotIn("protected",calls)

    def test_rollback_target_must_be_exact_holding_no_foreign_overwrite(self):
        calls=[]
        writer=SimpleNamespace(account="account",request=lambda *args: calls.append(args) or
             (200,{"id":HELD["deployment_id"]}))
        with patch.object(cutover,"snapshot",side_effect=[(NEW,"PROTECTED",True,{}),((SHA,HELD["deployment_id"]),"HOLD",True,{})]):
            cutover.safe_rollback(object(),writer,directory=Path("/fixture"),sha=SHA,held=HELD,
                       forward_message="PROTECTED",holding_observe=lambda *_:HELD)
        self.assertEqual(calls,[("POST","/accounts/account/pages/projects/shadowops-universe-staging/deployments/"+HELD["deployment_id"]+"/rollback")])
        calls.clear()
        with patch.object(cutover,"snapshot",return_value=(NEW,"FOREIGN",True,{})):
            with self.assertRaises(cutover.CutoverBlocked):
                cutover.safe_rollback(object(),writer,directory=Path("/fixture"),sha=SHA,held=HELD,
                          forward_message="PROTECTED",holding_observe=lambda *_:HELD)
        self.assertEqual(calls,[])
        writer.request=lambda *args: (_ for _ in ()).throw(OSError("lost response"))
        with patch.object(cutover,"snapshot",side_effect=[(NEW,"PROTECTED",True,{}),((SHA,HELD["deployment_id"]),"HOLD",True,{})]):
            self.assertTrue(cutover.safe_rollback(object(),writer,directory=Path("/fixture"),sha=SHA,held=HELD,
                                   forward_message="PROTECTED",holding_observe=lambda *_:HELD))

    def test_rollback_waits_for_exact_holding_guest_propagation_without_second_post(self):
        calls=[]
        writer=SimpleNamespace(account="account",request=lambda *args: calls.append(args) or
             (200,{"id":HELD["deployment_id"]}))
        target=(SHA,HELD["deployment_id"])
        observations=iter((ValueError("old edge"),HELD))
        def observe(*args):
            result=next(observations)
            if isinstance(result,Exception):raise result
            return result
        with patch.object(cutover,"snapshot",side_effect=[(NEW,"PROTECTED",True,{}),(target,"HOLD",True,{}),(target,"HOLD",True,{})]):
            self.assertTrue(cutover.safe_rollback(object(),writer,directory=Path("/fixture"),sha=SHA,held=HELD,
                   forward_message="PROTECTED",holding_observe=observe,sleep=lambda _:None))
        self.assertEqual(len(calls),1)

    def test_context_admits_only_explicit_reviewed_manual_staging(self):
        env={**ENV,"GITHUB_SHA":SHA,"GITHUB_REPOSITORY":cutover.admission.REPO,
             "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":"refs/heads/main",
             "GITHUB_RUN_ATTEMPT":"1","PORTAL_CUTOVER_CONFIRM":cutover.CONFIRM,
             "REVIEWED_INFRA_SHA":SHA,"PORTAL_IDENTITY_SHA":ISSUER,"OCI_REGION":"eu-frankfurt-1",
             "PORTAL_REVIEW_DIGEST_A":"e"*32,"PORTAL_REVIEW_DIGEST_B":"e"*32,
             "CLOUDFLARE_API_TOKEN":"write-fixture","CLOUDFLARE_INVENTORY_READ_TOKEN":"read-fixture"}
        self.assertEqual(cutover.require_context(env),(SHA,ISSUER,REVIEW))
        self.assertEqual(cutover.require_context({**env,"PORTAL_CUTOVER_CONFIRM":cutover.RESUME,
                         "PORTAL_HOLDING_SHA":OLD[0],"PORTAL_REVIEW_DIGEST_A":"","PORTAL_REVIEW_DIGEST_B":""}),
                         (SHA,ISSUER,None))
        self.assertEqual(cutover.require_context({**env,"PORTAL_CUTOVER_CONFIRM":cutover.RESUME_BOUND,
                         "PORTAL_HOLDING_SHA":OLD[0]}),(SHA,ISSUER,REVIEW))
        for key,bad in (("GITHUB_RUN_ATTEMPT","2"),("GITHUB_REF","refs/heads/feature"),
                        ("PORTAL_CUTOVER_CONFIRM","REVIEW_ONLY"),("OCI_REGION","us-ashburn-1"),
                        ("PORTAL_TEST_USERNAME","personal_user"),("PORTAL_TEST_PASSWORD","short")):
            with self.assertRaises(cutover.CutoverBlocked):
                cutover.require_context({**env,key:bad})

    def test_fresh_plan_auto_observes_relevant_main_without_write_token(self):
        plan=(Path(__file__).resolve().parents[1]/".github/workflows/portal-cutover-preflight.yml").read_text()
        self.assertIn("push:",plan)
        self.assertIn("scripts/portal_protected_cutover.py",plan)
        self.assertIn("scripts/portal_staging_receipt.py",plan)
        self.assertIn("CLOUDFLARE_INVENTORY_READ_TOKEN",plan)
        self.assertNotIn("secrets.CLOUDFLARE_API_TOKEN",plan)
        self.assertIn("python3 scripts/portal_cutover_preflight.py plan",plan)

    def test_explicit_workflow_scope_and_separate_build(self):
        workflow=(Path(__file__).resolve().parents[1]/".github/workflows/portal-protected-cutover.yml").read_text()
        unprivileged,privileged=workflow.split("\n  publish:\n",1)
        contracts,preflight=unprivileged.split("\n  credential-preflight:\n",1)
        credentials,candidate=preflight.split("\n  candidate:\n",1)
        self.assertNotIn("secrets.",contracts)
        self.assertNotIn("secrets.",candidate)
        self.assertIn("PORTAL_E2E_USERNAME",credentials)
        self.assertIn("PORTAL_E2E_PASSWORD",credentials)
        self.assertNotIn("CLOUDFLARE",credentials)
        self.assertIn("needs: credential-preflight",candidate)
        self.assertNotIn("\n  push:",unprivileged)
        for marker in ("github.event_name == 'workflow_dispatch'", "github.ref == 'refs/heads/main'",
                       "github.repository == 'evilsysadmin/shadowops-infra'",
                       "inputs.confirm == 'PROTECT_PORTAL_STAGING_NOW'", "environment: staging",
                       "group: shadowops-universe-staging-protected-policy","cancel-in-progress: false"):
            self.assertIn(marker,privileged)
        self.assertIn("PORTAL_E2E_USERNAME",privileged)
        self.assertIn("PORTAL_E2E_PASSWORD",privileged)
        self.assertNotIn("SNOOKER_E2E",workflow)


if __name__=="__main__":
    unittest.main()
