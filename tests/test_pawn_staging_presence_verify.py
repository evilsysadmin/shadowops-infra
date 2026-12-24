import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pawn_staging_presence_verify as p

INFRA = "a"*40
IDENTITY = "b"*40
RELEASE = "c"*16
HANDLE = "d"*47
TOKEN = "fixture.fixture.fixture"
BASE = {"Cache-Control":"no-store"}
ENV = {"GITHUB_REPOSITORY":"evilsysadmin/shadowops-infra","GITHUB_REPOSITORY_ID":"1421049151",
       "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":"refs/heads/main","GITHUB_RUN_ATTEMPT":"1",
       "GITHUB_SHA":INFRA,"GITHUB_ACTOR":"github-actions[bot]","PRESENCE_CONFIRM":p.CONFIRM,
       "PRESENCE_REQUEST_ID":"123","PRESENCE_INFRA_SHA":INFRA,"PRESENCE_IDENTITY_SHA":IDENTITY,
       "PRESENCE_PAWN_RELEASE":RELEASE,"PORTAL_TEST_USERNAME":"portal_e2e","PORTAL_TEST_PASSWORD":"f"*20}

def cookie(name,value):
    return dict(BASE, **{"Set-Cookie":name+"="+value+"; Secure; HttpOnly; SameSite=Lax; Path=/"})

def response(status,headers=BASE,value=None):
    return status, headers, json.dumps(value).encode() if value is not None else b""

def fixture(overrides=None):
    expected=[
        ("identity-release",None,None,response(200,value={"service":"shadowops-identity","environment":"staging","source_sha":IDENTITY})),
        ("admin",{"limit":1},None,response(401)),
        ("presence",{"phase":"playing"},None,response(401)),
        ("login",{"username":"portal_e2e","password":"f"*20},None,response(204,cookie(p.SSO_COOKIE,HANDLE))),
        ("admin",{"limit":1},HANDLE,response(401)),
        ("token",{},HANDLE,response(200,value={"token":TOKEN})),
        ("exchange",{"token":TOKEN},None,response(200,cookie(p.PAWN_COOKIE,TOKEN))),
        ("release",None,TOKEN,response(200,dict(BASE, **{"X-Pawn-Action-Release":RELEASE,"Server-Timing":'pawn-release;desc="'+RELEASE+'"'}))),
        ("cross-origin",{"phase":"playing"},TOKEN,response(403)),
        ("presence",{"phase":"invalid"},TOKEN,response(400)),
        ("presence",{"phase":"playing"},TOKEN,response(204)),
        ("release",None,TOKEN,response(200,dict(BASE, **{"X-Pawn-Action-Release":RELEASE,"Server-Timing":'pawn-release;desc="'+RELEASE+'"'}))),
        ("logout",{},HANDLE,response(204)),
        ("presence",{"phase":"playing"},TOKEN,response(401)),
        ("identity-release",None,None,response(200,value={"service":"shadowops-identity","environment":"staging","source_sha":IDENTITY})),
    ]
    if overrides:
        for i,value in overrides.items():
            expected[i]=(*expected[i][:3],value)
    return expected

class PresenceTests(unittest.TestCase):
    def test_exact_chain(self):
        rows=fixture()
        call=Mock(side_effect=[x[3] for x in rows])
        result=p.verify(ENV,call=call)
        self.assertIn("heartbeat=204 logout=204 revoked=401",result)
        self.assertIn("pawn_release="+RELEASE,result)
        self.assertNotIn(TOKEN,result)
        self.assertNotIn(HANDLE,result)
        self.assertEqual(call.call_args_list,[unittest.mock.call(route,payload,credential=credential) for route,payload,credential,_ in rows])

    def test_wrong_live_release_stops_before_heartbeat_and_logs_out(self):
        rows=fixture({7:response(200,dict(BASE, **{"X-Pawn-Action-Release":"0"*16}))})
        call=Mock(side_effect=[x[3] for x in rows[:8]]+[response(204)])
        with self.assertRaises(p.Blocked) as error:
            p.verify(ENV,call=call)
        self.assertEqual(error.exception.phase,"pawn-before")
        call.assert_called_with("logout",{},credential=HANDLE)

    def test_platform_timing_allowed_but_duplicate_pawn_receipt_denied(self):
        for metrics, good in [('cfEdge;dur=2, pawn-release;desc="'+RELEASE+'"',True),
                              ('pawn-release;desc="'+RELEASE+'", pawn-release;desc="'+RELEASE+'"',False)]:
            rows=fixture({7:response(200,dict(BASE, **{"X-Pawn-Action-Release":RELEASE,"Server-Timing":metrics}))})
            if good:
                self.assertIn("heartbeat=204",p.verify(ENV,call=Mock(side_effect=[x[3] for x in rows])))
            else:
                call=Mock(side_effect=[x[3] for x in rows[:8]]+[response(204)])
                with self.assertRaises(p.Blocked):
                    p.verify(ENV,call=call)
                call.assert_called_with("logout",{},credential=HANDLE)

    def test_unexpected_admin_access_fails_before_token(self):
        rows=fixture({4:response(200)})
        call=Mock(side_effect=[x[3] for x in rows[:5]]+[response(204)])
        with self.assertRaises(p.Blocked) as error:
            p.verify(ENV,call=call)
        self.assertEqual(error.exception.phase,"ordinary-admin")
        call.assert_called_with("logout",{},credential=HANDLE)
        self.assertEqual(call.call_count,6)

    def test_bad_heartbeat_releases_only_fixture_session(self):
        rows=fixture({10:response(503)})
        call=Mock(side_effect=[x[3] for x in rows[:11]]+[response(204)])
        with self.assertRaises(p.Blocked) as error:
            p.verify(ENV,call=call)
        self.assertEqual(error.exception.phase,"heartbeat")
        call.assert_called_with("logout",{},credential=HANDLE)

    def test_wrong_context_never_requests(self):
        for key,value in [("GITHUB_REF","refs/heads/other"),("GITHUB_RUN_ATTEMPT","2"),
                          ("GITHUB_REPOSITORY_ID","99"),("PRESENCE_INFRA_SHA","c"*40),
                          ("GITHUB_ACTOR","attacker"),("PRESENCE_PAWN_RELEASE","c"*16+";id"),
                          ("PORTAL_TEST_USERNAME","real-player"),("PRESENCE_CONFIRM","REVIEW_ONLY")]:
            with self.subTest(key=key):
                call=Mock()
                with self.assertRaises(p.Blocked):
                    p.verify(dict(ENV,**{key:value}),call=call)
                call.assert_not_called()

    def test_manual_requires_owner(self):
        env=dict(ENV,PRESENCE_REQUEST_ID="",PRESENCE_INFRA_SHA="",GITHUB_ACTOR="evilsysadmin")
        self.assertIn("heartbeat=204",p.verify(env,call=Mock(side_effect=[x[3] for x in fixture()])))
        with self.assertRaises(p.Blocked):
            p.verify(dict(env,GITHUB_ACTOR="attacker"),call=Mock())

    def test_request_pins_hosts_does_not_read_inventory_or_follow_redirect(self):
        opener=MagicMock()
        response_obj=opener.open.return_value.__enter__.return_value
        response_obj.code=200
        response_obj.headers=BASE
        with patch.object(p.urllib.request,"build_opener",return_value=opener):
            p.request("admin",{"limit":1},credential=HANDLE)
            req=opener.open.call_args.args[0]
            self.assertEqual(req.full_url,p.IDENTITY+"/api/identity/admin/accounts")
            self.assertEqual(req.headers["Cookie"],p.SSO_COOKIE+"="+HANDLE)
            response_obj.read.assert_not_called()
            p.request("presence",{"phase":"playing"},credential=TOKEN)
            req=opener.open.call_args.args[0]
            self.assertEqual(req.full_url,p.PAWN+"/api/pawn-action/presence")
            self.assertEqual(req.headers["Cookie"],p.PAWN_COOKIE+"="+TOKEN)
            self.assertNotIn(HANDLE,str(req.headers))
            self.assertIsNone(p.NoRedirect().redirect_request(None,None,None,None,None,None))

    def test_workflow_uses_only_existing_synthetic_credentials(self):
        workflow=(Path(__file__).resolve().parents[1]/".github/workflows/pawn-staging-presence-verify.yml").read_text()
        self.assertIn("github.run_attempt == '1'",workflow)
        self.assertIn("github.actor == 'evilsysadmin'",workflow)
        self.assertIn("github.actor == 'github-actions[bot]'",workflow)
        self.assertIn("inputs.infra_sha == github.sha",workflow)
        self.assertIn("environment: staging",workflow)
        self.assertIn("contents: read",workflow)
        self.assertNotIn("actions: write",workflow)
        self.assertEqual(workflow.count("secrets."),2)
        self.assertIn("secrets.PORTAL_E2E_USERNAME",workflow)
        self.assertIn("secrets.PORTAL_E2E_PASSWORD",workflow)

if __name__ == "__main__":
    unittest.main()
