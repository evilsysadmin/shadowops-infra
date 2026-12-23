import json
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import identity_staging_invite_verify as op

ENV={"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REPOSITORY":"evilsysadmin/shadowops-infra",
     "GITHUB_REF":"refs/heads/main","INVITE_VERIFY_CONFIRM":"VERIFY_STAGING_INVITATION",
     "INVITE_IDENTITY_SHA":"a"*40,"PORTAL_TEST_USERNAME":"portal_e2e",
     "PORTAL_TEST_PASSWORD":"syntheticportalpassword","SHADOWOPS_STAGING_INVITE_CODE":"synthetic-invite-verify"}

class VerifyTests(unittest.TestCase):
    def test_existing_account_and_exact_release(self):
        calls=[]
        def req(path,body=None):
            calls.append((path,body))
            if path.endswith('/release'):
                return 200,json.dumps({"service":"shadowops-identity","environment":"staging","source_sha":"a"*40}).encode()
            if path.endswith(('/login','/logout')):
                return 204,b''
            return (409 if body.get('inviteCode') == ENV['SHADOWOPS_STAGING_INVITE_CODE'] and len(body['password']) >= 8 and '!' in body['password'] else 401),b''
        result=op.verify(ENV,request=req)
        self.assertIn("correct_existing=409",result)
        self.assertNotIn(ENV['SHADOWOPS_STAGING_INVITE_CODE'],result)
        self.assertEqual([x[0] for x in calls],["/api/identity/release","/api/identity/login",
            "/api/identity/register","/api/identity/register","/api/identity/register",
            "/api/identity/register","/api/identity/register","/api/identity/logout","/api/identity/release"])
        self.assertEqual(calls[1][1]["password"], ENV["PORTAL_TEST_PASSWORD"])
        self.assertEqual(len(calls[4][1]["password"]),8)
        self.assertTrue(calls[4][1]["password"].endswith("!"))
        self.assertEqual(len(calls[5][1]["password"]),7)
        self.assertTrue(calls[6][1]["password"].isalpha())
        self.assertIn("min8_symbol=409 short=401 no_symbol=401",result)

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

    def test_release_http_status_is_redacted_and_phase_specific(self):
        with self.assertRaises(op.VerifyBlocked) as cm:
            op.verify(ENV,request=lambda *a:(403,b"private-body"))
        self.assertEqual(cm.exception.phase,"release-before")
        self.assertEqual(cm.exception.status,403)
        self.assertNotIn("private-body",str(cm.exception))

    def test_wrong_invite_phase_distinguished_from_correct_duplicate(self):
        def req(path,body=None):
            if path.endswith('/release'):
                return 200,json.dumps({"service":"shadowops-identity","environment":"staging","source_sha":"a"*40}).encode()
            if path.endswith(('/login','/logout')):
                return 204,b''
            return (401 if not body.get('inviteCode') else 403),b'private-body'
        with self.assertRaises(op.VerifyBlocked) as cm:
            op.verify(ENV,request=req)
        self.assertEqual(cm.exception.phase,"invite-wrong")
        self.assertEqual(cm.exception.status,403)

    def test_transport_failure_has_constant_phase(self):
        def req(*a):
            raise OSError("private transport context")
        with self.assertRaises(op.VerifyBlocked) as cm:
            op.verify(ENV,request=req)
        self.assertEqual(cm.exception.phase,"release-before-transport")
        self.assertIsNone(cm.exception.status)

    def test_correlated_dispatch_requires_exact_bot_context_before_network(self):
        from unittest.mock import Mock
        env={**ENV,"INVITE_DISPATCH_REQUEST":"456","INVITE_DISPATCH_INFRA_SHA":"b"*40,
             "GITHUB_SHA":"b"*40,"GITHUB_ACTOR":"github-actions[bot]","GITHUB_RUN_ATTEMPT":"1"}
        for change in ({"INVITE_DISPATCH_REQUEST":"x"}, {"GITHUB_SHA":"c"*40},
                       {"GITHUB_ACTOR":"evilsysadmin"}, {"GITHUB_RUN_ATTEMPT":"2"},
                       {"INVITE_DISPATCH_INFRA_SHA":""}):
            read=Mock()
            with self.assertRaises(op.VerifyBlocked) as cm:
                op.verify({**env,**change},request=read)
            self.assertEqual(cm.exception.phase,"dispatch-context")
            read.assert_not_called()
        def req(path,body=None):
            if path.endswith('/release'):
                return 200,json.dumps({"service":"shadowops-identity","environment":"staging","source_sha":"a"*40}).encode()
            if path.endswith(('/login','/logout')):
                return 204,b''
            return (409 if body.get('inviteCode') == ENV['SHADOWOPS_STAGING_INVITE_CODE'] and len(body['password']) >= 8 and '!' in body['password'] else 401),b''
        self.assertIn("STAGING_INVITATION_VERIFIED", op.verify(env,request=req))
