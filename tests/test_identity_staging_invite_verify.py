import json
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import identity_staging_invite_verify as op

ENV={"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REPOSITORY":"evilsysadmin/shadowops-infra",
     "GITHUB_REF":"refs/heads/main","INVITE_VERIFY_CONFIRM":"VERIFY_STAGING_INVITATION",
     "INVITE_IDENTITY_SHA":"a"*40,"PORTAL_TEST_USERNAME":"portal_e2e",
     "PORTAL_TEST_PASSWORD":"synthetic-portal-password","SHADOWOPS_STAGING_INVITE_CODE":"synthetic-invite-verify"}

class VerifyTests(unittest.TestCase):
    def test_existing_account_and_exact_release(self):
        calls=[]
        def req(path,body=None):
            calls.append((path,body))
            if path.endswith('/release'):
                return 200,json.dumps({"service":"shadowops-identity","environment":"staging","source_sha":"a"*40}).encode()
            if path.endswith(('/login','/logout')):
                return 204,b''
            return (409 if body.get('inviteCode') == ENV['SHADOWOPS_STAGING_INVITE_CODE'] else 401),b''
        result=op.verify(ENV,request=req)
        self.assertIn("correct_existing=409",result)
        self.assertNotIn(ENV['SHADOWOPS_STAGING_INVITE_CODE'],result)
        self.assertEqual([x[0] for x in calls],["/api/identity/release","/api/identity/login",
            "/api/identity/register","/api/identity/register","/api/identity/register","/api/identity/logout","/api/identity/release"])

    def test_missing_login_blocks_all_registration_and_non_synthetic_account_is_denied(self):
        calls=[]
        def req(path,body=None):
            calls.append(path)
            if path.endswith('/release'):
                return 200,json.dumps({"service":"shadowops-identity","environment":"staging","source_sha":"a"*40}).encode()
            return 401,b''
        with self.assertRaises(op.VerifyBlocked):
            op.verify(ENV,request=req)
        self.assertEqual(calls,["/api/identity/release","/api/identity/login"])
        with self.assertRaises(op.VerifyBlocked):
            op.verify({**ENV,"PORTAL_TEST_USERNAME":"personal"},request=lambda *a:self.fail("must not connect"))

    def test_unexpected_acceptance_detected_and_logout_still_attempted(self):
        calls=[]
        def req(path,body=None):
            calls.append(path)
            if path.endswith('/release'):
                return 200,json.dumps({"service":"shadowops-identity","environment":"staging","source_sha":"a"*40}).encode()
            if path.endswith(('/login','/logout')):
                return 204,b''
            return 409,b''
        with self.assertRaises(op.VerifyBlocked):
            op.verify(ENV,request=req)
        self.assertEqual(calls[-1],"/api/identity/logout")
