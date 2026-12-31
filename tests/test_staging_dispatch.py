import copy
import datetime as dt
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import staging_dispatch as d

INFRA = "a" * 40
IDENTITY = "b" * 40
TIME = "2026-12-23T21:24:00Z"
NOW = dt.datetime.fromisoformat("2026-12-23T21:25:00+00:00")
USER = {"id": d.OWNER_ID, "login": d.OWNER, "type": "User"}


class DispatchTests(unittest.TestCase):
    def setUp(self):
        self.env = {"GITHUB_REPOSITORY": d.REPO, "GITHUB_REPOSITORY_ID": str(d.REPO_ID),
                    "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "issue_comment",
                    "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": INFRA,
                    "GITHUB_ACTOR": d.OWNER, "GITHUB_TRIGGERING_ACTOR": d.OWNER,
                    "DISPATCH_ISSUE": "123"}
        self.event = {"action": "created", "repository": {"id": d.REPO_ID, "full_name": d.REPO},
                      "sender": dict(USER),
                      "issue": {"number": 123, "state": "open", "user": dict(USER), "author_association": "OWNER"},
                      "comment": {"id": 456, "user": dict(USER), "author_association": "OWNER",
                                  "created_at": TIME, "updated_at": TIME,
                                  "body": f"/shadowops staging identity-probe {INFRA} {IDENTITY}"}}
        self.current_comment = dict(self.event["comment"], issue_url=f"https://api.github.com/repos/{d.REPO}/issues/123")
        self.call = Mock(side_effect=[self.event["issue"], self.current_comment,
                                     {"object": {"sha": INFRA}}, None])

    def test_bridge_release_owner_only_exact_child(self):
        body=f"/shadowops staging bridge-release {INFRA} {IDENTITY}"
        self.event["comment"]["body"]=body
        self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.BRIDGE_RELEASE_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[action]=release","-f",f"inputs[game_sha]={IDENTITY}")
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA,"SOURCE_SHA":IDENTITY}
        repo={"id":d.BRIDGE_SOURCE_ID,"full_name":d.BRIDGE_SOURCE,"private":False,"default_branch":"main"}
        def verify(comment=None,main=INFRA,source=IDENTITY,repository=repo,context=env):
            call=Mock(side_effect=[self.event["issue"],comment or self.current_comment,{"object":{"sha":main}},repository,{"object":{"sha":source}}])
            return d.admit_bridge_release(context,NOW,call)
        self.assertTrue(verify())
        for bad in ({**self.current_comment,"body":body+" extra"},{**self.current_comment,"updated_at":"2026-12-23T21:24:01Z"},{**self.current_comment,"user":{**USER,"id":1}},
                    {**self.current_comment,"body":body.replace("staging","production")}):
            with self.assertRaises(d.Blocked): verify(comment=bad)
        with self.assertRaises(d.Blocked): verify(main=IDENTITY)
        with self.assertRaises(d.Blocked): verify(source=INFRA)
        with self.assertRaises(d.Blocked): verify(repository={**repo,"id":1})
        with self.assertRaises(d.Blocked): verify(context={**env,"GITHUB_RUN_ATTEMPT":"2"})
        with self.assertRaises(d.Blocked): verify(context={**env,"GITHUB_ACTOR":"attacker"})

    def test_bridge_read_only_audit_command_cannot_authorize_release(self):
        body=f"/shadowops staging bridge-release-audit {INFRA} {IDENTITY}"
        self.event["comment"]["body"]=body; self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.BRIDGE_RELEASE_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[action]=release-audit","-f",f"inputs[game_sha]={IDENTITY}")
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA,"SOURCE_SHA":IDENTITY}
        repo={"id":d.BRIDGE_SOURCE_ID,"full_name":d.BRIDGE_SOURCE,"private":False,"default_branch":"main"}
        def verify(audit,comment):
            return d.admit_bridge_release(env,NOW,Mock(side_effect=[self.event["issue"],comment,{"object":{"sha":INFRA}},repo,{"object":{"sha":IDENTITY}}]),audit=audit)
        self.assertTrue(verify(True,self.current_comment))
        with self.assertRaises(d.Blocked): verify(False,self.current_comment)
        with self.assertRaises(d.Blocked): verify(True,{**self.current_comment,"body":body.replace("release-audit","release")})

    def test_identity_build_dispatch_has_only_fixed_main_and_request(self):
        body=f"/shadowops staging identity-image-build {INFRA}"
        self.event["comment"]["body"]=body
        self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.IMAGE_BUILD_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}")
        for invalid in (body+" extra", body+";id", body.replace(INFRA, IDENTITY), body.replace("staging", "production")):
            self.event["comment"]["body"]=invalid
            call=Mock()
            with self.assertRaises(d.Blocked):
                d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_identity_build_child_rechecks_owner_exact_current_main(self):
        body=f"/shadowops staging identity-image-build {INFRA}"
        self.current_comment["body"]=body
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA}
        def verify(comment=None, main=INFRA, context=env):
            call=Mock(side_effect=[self.event["issue"],comment or self.current_comment,{"object":{"sha":main}}])
            return d.admit_image_build(context,NOW,call)
        self.assertIn("request_id=456",verify())
        for comment in ({**self.current_comment,"updated_at":"2026-12-23T21:24:01Z"},
                        {**self.current_comment,"body":body+" extra"},
                        {**self.current_comment,"user":{**USER,"id":1}}):
            with self.assertRaises(d.Blocked):
                verify(comment)
        with self.assertRaises(d.Blocked):
            verify(main=IDENTITY)
        with self.assertRaises(d.Blocked):
            verify(context={**env,"GITHUB_TRIGGERING_ACTOR":"attacker"})
        with self.assertRaises(d.Blocked):
            verify(context={**env,"INFRA_SHA":IDENTITY})

    def test_read_only_backend_tunnel_inspect_dispatch_is_fixed(self):
        body=f"/shadowops staging backend-tunnel-inspect tactics-of-matthias {INFRA} {IDENTITY}"
        self.event["comment"]["body"]=body
        self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.BACKEND_TUNNEL_INSPECT_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[project]=tactics-of-matthias","-f",f"inputs[source_sha]={IDENTITY}",
            "-f","inputs[confirm]=INSPECT_REGISTERED_STAGING_TUNNEL")
        for bad in (body+" extra",body.replace("tactics-of-matthias","other"),body.replace("staging","production")):
            self.event["comment"]["body"]=bad
            call=Mock()
            with self.assertRaises(d.Blocked):
                d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_backend_dns_dispatch_is_owner_exact_first_run_only(self):
        body=f"/shadowops staging backend-dns tactics-of-matthias {INFRA} {IDENTITY} 12345"
        self.event["comment"]["body"]=body
        self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.BACKEND_DNS_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[project]=tactics-of-matthias","-f",f"inputs[source_sha]={IDENTITY}",
            "-f","inputs[first_run_id]=12345","-f","inputs[confirm]=PUBLISH_REGISTERED_STAGING_BACKEND_DNS")
        for bad in (body+" extra",body.replace("12345","abc"),body.replace("staging","production")):
            self.event["comment"]["body"]=bad
            call=Mock()
            with self.assertRaises(d.Blocked):
                d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_registered_edge_bind_dispatch_owner_only_exact_dns_run(self):
        body=f"/shadowops staging backend-edge-bind tactical-shadowops {INFRA} {IDENTITY} 12345"
        self.event["comment"]["body"]=body
        self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.REGISTERED_EDGE_BIND_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[mode]=save-bind","-f",f"inputs[source_sha]={IDENTITY}","-f","inputs[dns_run_id]=12345")
        for bad in (body+" extra",body.replace("12345","abc"),body.replace("staging","production"),body.replace("tactical-shadowops","tactics-of-matthias")):
            self.event["comment"]["body"]=bad
            call=Mock()
            with self.assertRaises(d.Blocked):
                d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_registered_release_control_dispatch_only_fixed_operations(self):
        operation="challenge registered-tactics committed "+IDENTITY+" "+"a"*16
        body=f"/shadowops staging a1-registered-release {INFRA} {operation}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.REGISTERED_RELEASE_CONTROL_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f",f"inputs[operation]={operation}")
        for bad in (body+" extra",body.replace("staging","production"),body.replace("registered-tactics","other"),
                    body.replace(operation,"bash -c id"),body.replace(operation,"apply registered-tactics "+"a"*951)):
            self.event["comment"]["body"]=bad
            call=Mock()
            with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_registered_train_dispatch_only_exact_tactical_modes(self):
        tx="c"*64
        for mode in ("inspect","release"):
            body=f"/shadowops staging a1-registered-train {mode} {INFRA} registered-tactical {tx} {IDENTITY}"
            self.event["comment"]["body"]=body;self.current_comment["body"]=body
            call=Mock(side_effect=[self.event["issue"],self.current_comment,{"object":{"sha":INFRA}},None])
            d.dispatch(self.event,self.env,NOW,call)
            call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.REGISTERED_TRAIN_WORKFLOW}/dispatches",
                "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
                "-f",f"inputs[mode]={mode}","-f","inputs[lane]=registered-tactical","-f",f"inputs[transaction]={tx}","-f",f"inputs[frontend_sha]={IDENTITY}")
        for bad in (body+" extra",body.replace("train release","train apply"),body.replace("staging","production"),
                    body.replace("registered-tactical","registered-tactics"),body.replace(tx,"c"*63)):
            self.event["comment"]["body"]=bad
            call=Mock()
            with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_registered_auth_dispatch_only_bounded_data(self):
        token="a"*900
        body=f"/shadowops staging a1-registered-auth {INFRA} {token}"
        self.event["comment"]["body"]=body
        self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.REGISTERED_AUTH_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f",f"inputs[challenge]={token}")
        for bad in (body+" extra",body.replace("staging","production"),body.replace(token,"a"*951),body.replace(token,"$(echo x)")):
            self.event["comment"]["body"]=bad
            call=Mock()
            with self.assertRaises(d.Blocked):
                d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_backend_dns_recovery_only_tactical_owner_exact_failed_run(self):
        body=f"/shadowops staging backend-dns-recover tactical-shadowops {INFRA} {IDENTITY} 12345"
        self.event["comment"]["body"]=body
        self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.BACKEND_DNS_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[project]=tactical-shadowops","-f",f"inputs[source_sha]={IDENTITY}",
            "-f","inputs[first_run_id]=12345","-f","inputs[confirm]=RECOVER_REGISTERED_STAGING_BACKEND_DNS")
        for bad in (body+" extra",body.replace("12345","abc"),body.replace("staging","production"),body.replace("tactical-shadowops","tactics-of-matthias")):
            self.event["comment"]["body"]=bad
            call=Mock()
            with self.assertRaises(d.Blocked):
                d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_registered_r2_bucket_dispatch_uses_fixed_exact_project_and_mode(self):
        for mode,confirm in (("inventory",""),("create","tactics-staging-private")):
            body=f"/shadowops staging backend-r2-bucket {mode} tactics-of-matthias {INFRA}"
            self.event["comment"]["body"]=body
            self.current_comment["body"]=body
            call=Mock(side_effect=[self.event["issue"],self.current_comment,{"object":{"sha":INFRA}},None])
            d.dispatch(self.event,self.env,NOW,call)
            call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.REGISTERED_R2_BUCKET_WORKFLOW}/dispatches",
                "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
                "-f","inputs[project]=tactics-of-matthias","-f",f"inputs[operation]={mode}",
                "-f",f"inputs[confirm_bucket]={confirm}")
        for invalid in (body+" extra",body.replace("create","delete"),body.replace("tactics-of-matthias","other"),body.replace("staging","production")):
            self.event["comment"]["body"]=invalid
            call=Mock()
            with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_registered_r2_child_rechecks_owner_sha_exact_bucket_confirmation(self):
        body=f"/shadowops staging backend-r2-bucket create tactics-of-matthias {INFRA}"
        self.current_comment["body"]=body
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA,
             "PROJECT":"tactics-of-matthias","OPERATION":"create","CONFIRM_BUCKET":"tactics-staging-private"}
        def verify(e=env,comment=self.current_comment,main=INFRA):
            return d.admit_registered_r2_bucket(e,NOW,Mock(side_effect=[self.event["issue"],comment,{"object":{"sha":main}}]))
        self.assertTrue(verify())
        for patch in ({"CONFIRM_BUCKET":"foreign"},{"OPERATION":"inventory"},{"PROJECT":"other"},{"GITHUB_TRIGGERING_ACTOR":"someone"}):
            with self.assertRaises(d.Blocked):verify({**env,**patch})
        with self.assertRaises(d.Blocked):verify(main=IDENTITY)
        with self.assertRaises(d.Blocked):verify(comment={**self.current_comment,"updated_at":"2026-12-23T21:24:01Z"})

    def test_registered_r2_release_dispatch_requires_exact_source_and_release(self):
        for mode,release in (("plan","-"),("upload","releases/"+"a"*16)):
            body=f"/shadowops staging backend-r2-release {mode} tactics-of-matthias {INFRA} {IDENTITY} {release}"
            self.event["comment"]["body"]=body
            self.current_comment["body"]=body
            call=Mock(side_effect=[self.event["issue"],self.current_comment,{"object":{"sha":INFRA}},None])
            d.dispatch(self.event,self.env,NOW,call)
            call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.REGISTERED_R2_RELEASE_WORKFLOW}/dispatches",
                "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
                "-f","inputs[project]=tactics-of-matthias","-f",f"inputs[operation]={mode}",
                "-f",f"inputs[source_sha]={IDENTITY}","-f",f"inputs[confirm_release]={release if mode=='upload' else ''}")
        for invalid in (body+" extra",body.replace("upload","plan"),body.replace(release,"-"),body.replace("staging","production")):
            self.event["comment"]["body"]=invalid
            call=Mock()
            with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_registered_release_child_rechecks_owner_sha_and_release(self):
        release="releases/"+"a"*16
        self.current_comment["body"]=f"/shadowops staging backend-r2-release upload tactics-of-matthias {INFRA} {IDENTITY} {release}"
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA,
             "PROJECT":"tactics-of-matthias","OPERATION":"upload","SOURCE_SHA":IDENTITY,"CONFIRM_RELEASE":release}
        import project_registered_backend as backend
        repo={"id":backend.target("tactics-of-matthias")["source_repository_id"],"full_name":"evilsysadmin/tactics-of-matthias","private":False,"default_branch":"main"}
        def verify(e=env,comment=self.current_comment,main=INFRA,source=IDENTITY):
            return d.admit_registered_r2_release(e,NOW,Mock(side_effect=[self.event["issue"],comment,{"object":{"sha":main}},repo,{"object":{"sha":source}}]))
        self.assertTrue(verify())
        for patch in ({"CONFIRM_RELEASE":"-"},{"OPERATION":"plan"},{"PROJECT":"other"},{"SOURCE_SHA":"c"*40},{"GITHUB_TRIGGERING_ACTOR":"someone"}):
            with self.assertRaises(d.Blocked):verify({**env,**patch})
        with self.assertRaises(d.Blocked):verify(main=IDENTITY)
        with self.assertRaises(d.Blocked):verify(source=INFRA)

    def test_component_status_dispatch_fixed_no_mutation(self):
        body=f"/shadowops staging a1-staging-component-status {INFRA}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.CAPACITY_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[probe]=staging-component-status")
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA}
        def verify(comment=self.current_comment,main=INFRA,context=env):
            return d.admit_exact_main_owner_request(context,NOW,Mock(side_effect=[self.event["issue"],comment,{"object":{"sha":main}}]),operation="a1-staging-component-status")
        self.assertEqual(verify(),("456",INFRA))
        with self.assertRaises(d.Blocked):verify(main=IDENTITY)
        with self.assertRaises(d.Blocked):verify(context={**env,"GITHUB_ACTOR":"evilsysadmin"})
        with self.assertRaises(d.Blocked):verify(comment={**self.current_comment,"body":body+" extra"})

    def test_runtime_control_v2_owner_only_fixed_child(self):
        body=f"/shadowops staging a1-staging-runtime-control-v2 {INFRA}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.CAPACITY_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[probe]=staging-runtime-control-v2")
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA}
        def verify(comment,head=INFRA):
            return d.admit_exact_main_owner_request(env,NOW,Mock(side_effect=[self.event["issue"],comment,{"object":{"sha":head}}]),
                       operation="a1-staging-runtime-control-v2")
        self.assertEqual(verify(self.current_comment),("456",INFRA))
        for bad in ({**self.current_comment,"body":body+" extra"},{**self.current_comment,"user":{**USER,"id":1}},
                    {**self.current_comment,"body":body.replace("staging","production")}):
            with self.assertRaises(d.Blocked):verify(bad)
        with self.assertRaises(d.Blocked):verify(self.current_comment,IDENTITY)

    def test_fleet_census_dispatch_fixed_no_mutation(self):
        body=f"/shadowops staging a1-staging-fleet-census {INFRA}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.CAPACITY_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[probe]=staging-fleet-census")
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA}
        def verify(comment=self.current_comment,main=INFRA,context=env):
            return d.admit_exact_main_owner_request(context,NOW,Mock(side_effect=[self.event["issue"],comment,{"object":{"sha":main}}]),operation="a1-staging-fleet-census")
        self.assertEqual(verify(),("456",INFRA))
        with self.assertRaises(d.Blocked):verify(main=IDENTITY)
        with self.assertRaises(d.Blocked):verify(context={**env,"GITHUB_ACTOR":"evilsysadmin"})
        with self.assertRaises(d.Blocked):verify(comment={**self.current_comment,"body":body+" extra"})

    def test_registered_budget_exact_fixed_owner_dispatch(self):
        tx="c"*64
        body=f"/shadowops staging a1-registered-backup-budget {INFRA} registered-tactical {tx}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.REGISTERED_BUDGET_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[lane]=registered-tactical","-f",f"inputs[transaction]={tx}")
        for bad in (body+" extra",body.replace("staging","production"),body.replace("registered-tactical","arbitrary")):
            self.event["comment"]["body"]=bad
            call=Mock()
            with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_root_policy_sign_dispatch_and_exact_control(self):
        previous="f"*40;old="b"*64;new="c"*64
        body=f"/shadowops staging a1-registered-root-policy-sign {INFRA} {previous} {old} {new}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.REGISTERED_ROOT_POLICY_SIGN_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f",f"inputs[previous_source]={previous}","-f",f"inputs[previous_manifest]={old}","-f",f"inputs[candidate_manifest]={new}")
        self.setUp()
        body=f"/shadowops staging a1-registered-release {INFRA} root-policy recover {new}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.REGISTERED_RELEASE_CONTROL_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}","-f",f"inputs[operation]=root-policy recover {new}")
        self.event["comment"]["body"]=body+" --force"
        with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,Mock())

    def test_backup_access_dispatch_read_only_exact_main_owner_only(self):
        body=f"/shadowops staging a1-staging-backup-access {INFRA}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.CAPACITY_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[probe]=staging-backup-access")
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA}
        def verify(comment=self.current_comment,main=INFRA,context=env):
            return d.admit_exact_main_owner_request(context,NOW,Mock(side_effect=[self.event["issue"],comment,{"object":{"sha":main}}]),operation="a1-staging-backup-access")
        self.assertEqual(verify(),("456",INFRA))
        with self.assertRaises(d.Blocked):verify(main=IDENTITY)
        with self.assertRaises(d.Blocked):verify(context={**env,"GITHUB_ACTOR":"evilsysadmin"})
        with self.assertRaises(d.Blocked):verify(comment={**self.current_comment,"body":body.replace("access","custody")})

    def test_backup_custody_dispatch_exact_main_owner_only(self):
        body=f"/shadowops staging a1-staging-backup-custody {INFRA}"
        self.event["comment"]["body"]=body
        self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.BACKUP_CUSTODY_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}")
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA}
        def verify(comment=self.current_comment,main=INFRA,context=env):
            return d.admit_exact_main_owner_request(context,NOW,Mock(side_effect=[self.event["issue"],comment,{"object":{"sha":main}}]),operation="a1-staging-backup-custody")
        self.assertEqual(verify(),("456",INFRA))
        for bad in (body+" extra",body.replace("staging","production"),body.replace(INFRA,IDENTITY)):
            self.event["comment"]["body"]=bad
            call=Mock()
            with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()
        with self.assertRaises(d.Blocked):verify(main=IDENTITY)
        with self.assertRaises(d.Blocked):verify(context={**env,"GITHUB_ACTOR":"evilsysadmin"})
        with self.assertRaises(d.Blocked):verify(comment={**self.current_comment,"body":body.replace("custody","inventory")})

    def test_backup_inventory_dispatch_exact_main_only(self):
        body=f"/shadowops staging a1-staging-backup-inventory {INFRA}"
        self.event["comment"]["body"]=body
        self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.CAPACITY_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[probe]=staging-backup-inventory")
        for bad in (body+" extra",body.replace("staging","production"),body.replace(INFRA,IDENTITY)):
            self.event["comment"]["body"]=bad
            call=Mock()
            with self.assertRaises(d.Blocked):
                d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_shared_gate_pilot_dispatch_fixed_no_mutation(self):
        body=f"/shadowops staging a1-staging-shared-gate-pilot {INFRA}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.CAPACITY_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[probe]=staging-shared-gate-pilot")
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA}
        def verify(comment=self.current_comment,main=INFRA,context=env):
            return d.admit_exact_main_owner_request(context,NOW,Mock(side_effect=[self.event["issue"],comment,{"object":{"sha":main}}]),operation="a1-staging-shared-gate-pilot")
        self.assertEqual(verify(),("456",INFRA))
        with self.assertRaises(d.Blocked):verify(main=IDENTITY)
        with self.assertRaises(d.Blocked):verify(context={**env,"GITHUB_ACTOR":"evilsysadmin"})
        with self.assertRaises(d.Blocked):verify(comment={**self.current_comment,"body":body+" extra"})

    def test_tactics_browser_dispatch_is_exact_and_owner_only(self):
        release="d"*16
        body=f"/shadowops staging tactics-browser-verify {INFRA} {IDENTITY} {release}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.TACTICS_BROWSER_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f",f"inputs[source_sha]={IDENTITY}","-f",f"inputs[release]={release}")
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA,
             "TACTICS_SOURCE_SHA":IDENTITY,"TACTICS_RELEASE":release}
        import project_registered_backend as backend
        repo={"id":backend.target("tactics-of-matthias")["source_repository_id"],"full_name":"evilsysadmin/tactics-of-matthias","private":False,"default_branch":"main"}
        def verify(e=env,comment=self.current_comment,main=INFRA,source=IDENTITY,compare=None):
            calls=[self.event["issue"],comment,{"object":{"sha":main}},repo,{"object":{"sha":source}}]
            if source!=IDENTITY:calls.append(compare or {})
            return d.admit_tactics_browser(e,NOW,Mock(side_effect=calls))
        self.assertTrue(verify())
        for patch in ({"TACTICS_RELEASE":"e"*16},{"TACTICS_SOURCE_SHA":"c"*40},{"GITHUB_ACTOR":"evilsysadmin"}):
            with self.assertRaises(d.Blocked):verify({**env,**patch})
        with self.assertRaises(d.Blocked):verify(main=IDENTITY)
        with self.assertRaises(d.Blocked):verify(source=INFRA)
        compare={"status":"ahead","behind_by":0,"total_commits":1,"ahead_by":1,
                 "base_commit":{"sha":IDENTITY},"merge_base_commit":{"sha":IDENTITY},
                 "commits":[{"sha":INFRA}],"files":[{"filename":"api/internal/originauth/origin.go","status":"modified"}]}
        self.assertTrue(verify(source=INFRA,compare=compare))
        for bad in ({"status":"diverged"},{"behind_by":1},{"merge_base_commit":{"sha":"c"*40}},
                    {"commits":[]},{"files":[]},{"files":[{"filename":"src/browser/game.js","status":"modified"}]},
                    {"files":[{"filename":"api/private.json","status":"modified"}]},
                    {"files":[{"filename":"api/x.go","status":"renamed","previous_filename":"src/x.js"}]},
                    {"files":[{"filename":"api/x.go","status":"modified","previous_filename":"src/x.js"}]},
                    {"files":[{"filename":"api/x.go","status":"added"}]}):
            with self.assertRaises(d.Blocked):verify(source=INFRA,compare=dict(compare,**bad))
        with self.assertRaises(d.Blocked):verify(comment={**self.current_comment,"updated_at":"2026-12-23T21:24:01Z"})
        for invalid in (body+" extra",body.replace(release,"invalid"),body.replace("staging","production")):
            self.event["comment"]["body"]=invalid
            with self.assertRaises(d.Blocked):d.authorize(self.event,self.env,NOW)

    def test_registered_r2_update_is_exact_owner_and_distinct_predecessor(self):
        previous="c"*40
        body=f"/shadowops staging backend-r2-update tactics-of-matthias {INFRA} {IDENTITY} {previous}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.REGISTERED_R2_UPDATE_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[project]=tactics-of-matthias","-f",f"inputs[source_sha]={IDENTITY}",
            "-f",f"inputs[previous_sha]={previous}","-f","inputs[confirm]=UPDATE_PRIVATE_R2_STAGING")
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA,
             "REVIEWED_INFRA_SHA":INFRA,"PROJECT":"tactics-of-matthias","SOURCE_SHA":IDENTITY,
             "PREVIOUS_SHA":previous,"PRIVATE_R2_UPDATE_CONFIRM":"UPDATE_PRIVATE_R2_STAGING"}
        import project_registered_backend as backend
        repo={"id":backend.target("tactics-of-matthias")["source_repository_id"],"full_name":"evilsysadmin/tactics-of-matthias","private":False,"default_branch":"main"}
        def verify(e=env,comment=self.current_comment,main=INFRA,source=IDENTITY):
            return d.admit_registered_r2_update(e,NOW,Mock(side_effect=[self.event["issue"],comment,{"object":{"sha":main}},repo,{"object":{"sha":source}}]))
        self.assertTrue(verify())
        for patch in ({"PREVIOUS_SHA":IDENTITY},{"PROJECT":"pawn-action"},{"SOURCE_SHA":"d"*40},
                      {"PRIVATE_R2_UPDATE_CONFIRM":"REVIEW_ONLY"},{"GITHUB_TRIGGERING_ACTOR":"evilsysadmin"}):
            with self.assertRaises(d.Blocked):verify({**env,**patch})
        with self.assertRaises(d.Blocked):verify(main=IDENTITY)
        with self.assertRaises(d.Blocked):verify(source=INFRA)
        with self.assertRaises(d.Blocked):verify(comment={**self.current_comment,"updated_at":"2026-12-23T21:24:01Z"})
        for invalid in (body+" extra",body.replace(previous,IDENTITY),body.replace("staging","production")):
            self.event["comment"]["body"]=invalid
            with self.assertRaises(d.Blocked):d.authorize(self.event,self.env,NOW)

    def test_registered_r2_first_dispatch_binds_dns_and_holding(self):
        holding="c"*40; request="d"*32; release="releases/"+"e"*16
        body=f"/shadowops staging backend-r2-first tactics-of-matthias {INFRA} {IDENTITY} {holding} {request} {release} 12345"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.REGISTERED_R2_FIRST_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[project]=tactics-of-matthias","-f",f"inputs[source_sha]={IDENTITY}",
            "-f",f"inputs[holding_sha]={holding}","-f",f"inputs[holding_request_id]={request}",
            "-f",f"inputs[confirm_release]={release}","-f","inputs[dns_run_id]=12345",
            "-f","inputs[confirm]=PUBLISH_PRIVATE_R2_STAGING_FIRST")
        for bad in (body+" extra",body.replace("12345","--id"),body.replace("staging","production"),body.replace(release,"bucket")):
            self.event["comment"]["body"]=bad
            call=Mock()
            with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_exact_owner_dispatch(self):
        self.assertIn("request_id=456", d.dispatch(self.event, self.env, NOW, self.call))
        self.assertEqual(self.call.call_count, 4)
        self.call.assert_called_with("--method", "POST", f"repos/{d.REPO}/actions/workflows/{d.WORKFLOW}/dispatches",
                                     "-f", "ref=main", "-f", "inputs[request_id]=456",
                                     "-f", f"inputs[infra_sha]={INFRA}", "-f", f"inputs[identity_sha]={IDENTITY}")

    def test_invite_dispatch_has_only_fixed_confirmation_and_workflow(self):
        self.event["comment"]["body"] = f"/shadowops staging invite-verify {INFRA} {IDENTITY}"
        self.current_comment["body"] = self.event["comment"]["body"]
        d.dispatch(self.event, self.env, NOW, self.call)
        self.call.assert_called_with("--method", "POST", f"repos/{d.REPO}/actions/workflows/{d.INVITE_WORKFLOW}/dispatches",
                                     "-f", "ref=main", "-f", "inputs[request_id]=456",
                                     "-f", f"inputs[infra_sha]={INFRA}", "-f", f"inputs[identity_sha]={IDENTITY}",
                                     "-f", "inputs[confirm]=VERIFY_STAGING_INVITATION")

    def test_a1_candidate_dispatch_has_only_fixed_mode_and_exact_sha(self):
        self.event["comment"]["body"] = f"/shadowops staging a1-production-candidate {INFRA}"
        self.current_comment["body"] = self.event["comment"]["body"]
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.CAPACITY_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[probe]=production-candidate")
        for suffix in (" extra", ";id"):
            bad=copy.deepcopy(self.event)
            bad["comment"]["body"]+=suffix
            call=Mock()
            with self.assertRaises(d.Blocked):
                d.dispatch(bad,self.env,NOW,call)
            call.assert_not_called()

    def test_a1_load_dispatch_has_only_fixed_mode_and_exact_sha(self):
        self.event["comment"]["body"] = f"/shadowops staging a1-production-load {INFRA}"
        self.current_comment["body"] = self.event["comment"]["body"]
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.CAPACITY_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[probe]=production-load")
        for suffix in (" extra", ";id"):
            bad=copy.deepcopy(self.event)
            bad["comment"]["body"]+=suffix
            call=Mock()
            with self.assertRaises(d.Blocked):
                d.dispatch(bad,self.env,NOW,call)
            call.assert_not_called()

    def test_a1_staging_runtime_pilot_fixed_owner_and_child(self):
        body=f"/shadowops staging a1-staging-runtime-pilot {INFRA}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.CAPACITY_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[probe]=staging-runtime-pilot")
        for invalid in (body+" https://other.invalid",body+";id",body.replace("staging","production"),body.replace(INFRA,IDENTITY)):
            self.event["comment"]["body"]=invalid;call=Mock()
            with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA}
        def child(comment=None,main=INFRA,context=env):
            return d.admit_runtime_pilot(context,NOW,Mock(side_effect=[self.event["issue"],comment or self.current_comment,{"object":{"sha":main}}]))
        self.assertIn("STAGING_DISPATCH_A1_RUNTIME_PILOT_ADMITTED",child())
        for bad in ({**self.current_comment,"body":body.replace("pilot","observe")},{**self.current_comment,"user":{**USER,"id":1}},
                    {**self.current_comment,"updated_at":"2026-12-23T21:24:01Z"}):
            with self.assertRaises(d.Blocked):child(bad)
        with self.assertRaises(d.Blocked):child(main=IDENTITY)
        with self.assertRaises(d.Blocked):child(context={**env,"GITHUB_RUN_ATTEMPT":"2"})

    def test_a1_staging_runtime_rootless_fixed_owner_and_child(self):
        body=f"/shadowops staging a1-staging-runtime-rootless {INFRA}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.CAPACITY_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[probe]=staging-runtime-rootless")
        for invalid in (body+" https://other.invalid",body+";id",body.replace("staging","production"),body.replace(INFRA,IDENTITY)):
            self.event["comment"]["body"]=invalid;call=Mock()
            with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA}
        def child(comment=None,main=INFRA,context=env):
            return d.admit_runtime_rootless(context,NOW,Mock(side_effect=[self.event["issue"],comment or self.current_comment,{"object":{"sha":main}}]))
        self.assertIn("STAGING_DISPATCH_A1_RUNTIME_ROOTLESS_ADMITTED",child())
        for bad in ({**self.current_comment,"body":body.replace("rootless","observe")},{**self.current_comment,"user":{**USER,"id":1}},
                    {**self.current_comment,"updated_at":"2026-12-23T21:24:01Z"}):
            with self.assertRaises(d.Blocked):child(bad)
        with self.assertRaises(d.Blocked):child(main=IDENTITY)
        with self.assertRaises(d.Blocked):child(context={**env,"GITHUB_RUN_ATTEMPT":"2"})

    def test_a1_staging_runtime_dedicated_fixed_owner_and_child(self):
        body=f"/shadowops staging a1-staging-runtime-dedicated {INFRA}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.CAPACITY_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[probe]=staging-runtime-dedicated")
        for invalid in (body+" https://other.invalid",body+";id",body.replace("staging","production"),body.replace(INFRA,IDENTITY)):
            self.event["comment"]["body"]=invalid;call=Mock()
            with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA}
        def child(comment=None,main=INFRA,context=env):
            return d.admit_runtime_dedicated(context,NOW,Mock(side_effect=[self.event["issue"],comment or self.current_comment,{"object":{"sha":main}}]))
        self.assertIn("STAGING_DISPATCH_A1_RUNTIME_DEDICATED_ADMITTED",child())
        for bad in ({**self.current_comment,"body":body.replace("dedicated","observe")},{**self.current_comment,"user":{**USER,"id":1}},
                    {**self.current_comment,"updated_at":"2026-12-23T21:24:01Z"}):
            with self.assertRaises(d.Blocked):child(bad)
        with self.assertRaises(d.Blocked):child(main=IDENTITY)
        with self.assertRaises(d.Blocked):child(context={**env,"GITHUB_RUN_ATTEMPT":"2"})

    def test_a1_staging_runtime_control_fixed_owner_and_child(self):
        body=f"/shadowops staging a1-staging-runtime-control {INFRA}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.CAPACITY_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[probe]=staging-runtime-control")
        for invalid in (body+" https://other.invalid",body+";id",body.replace("staging","production"),body.replace(INFRA,IDENTITY)):
            self.event["comment"]["body"]=invalid;call=Mock()
            with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA}
        def child(comment=None,main=INFRA,context=env):
            return d.admit_runtime_control(context,NOW,Mock(side_effect=[self.event["issue"],comment or self.current_comment,{"object":{"sha":main}}]))
        self.assertIn("STAGING_DISPATCH_A1_RUNTIME_CONTROL_ADMITTED",child())
        for bad in ({**self.current_comment,"body":body.replace("control","observe")},{**self.current_comment,"user":{**USER,"id":1}},
                    {**self.current_comment,"updated_at":"2026-12-23T21:24:01Z"}):
            with self.assertRaises(d.Blocked):child(bad)
        with self.assertRaises(d.Blocked):child(main=IDENTITY)
        with self.assertRaises(d.Blocked):child(context={**env,"GITHUB_RUN_ATTEMPT":"2"})

    def test_a1_staging_runtime_observe_fixed_owner_and_child(self):
        body=f"/shadowops staging a1-staging-runtime-observe {INFRA}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.CAPACITY_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[probe]=staging-runtime-observe")
        for invalid in (body+" 18091",body+";id",body.replace("staging","production"),body.replace(INFRA,IDENTITY)):
            self.event["comment"]["body"]=invalid;call=Mock()
            with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()
        env={**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"github-actions[bot]",
             "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","INFRA_SHA":INFRA}
        def child(comment=None,main=INFRA,context=env):
            return d.admit_runtime_observe(context,NOW,Mock(side_effect=[self.event["issue"],comment or self.current_comment,{"object":{"sha":main}}]))
        self.assertIn("STAGING_DISPATCH_A1_RUNTIME_OBSERVE_ADMITTED",child())
        for bad in ({**self.current_comment,"body":body+" extra"},{**self.current_comment,"user":{**USER,"id":1}},
                    {**self.current_comment,"updated_at":"2026-12-23T21:24:01Z"}):
            with self.assertRaises(d.Blocked):child(bad)
        with self.assertRaises(d.Blocked):child(main=IDENTITY)
        with self.assertRaises(d.Blocked):child(context={**env,"GITHUB_RUN_ATTEMPT":"2"})

    def test_a1_capacity_dispatch_has_only_fixed_mode_and_exact_sha(self):
        self.event["comment"]["body"] = f"/shadowops staging a1-production-capacity {INFRA}"
        self.current_comment["body"] = self.event["comment"]["body"]
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.CAPACITY_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[probe]=production-capacity")
        for suffix in (" extra", ";id", " "+IDENTITY):
            bad=copy.deepcopy(self.event)
            bad["comment"]["body"]+=suffix
            call=Mock()
            with self.assertRaises(d.Blocked):
                d.dispatch(bad,self.env,NOW,call)
            call.assert_not_called()

    def test_registered_consumer_only_exact_project_and_pinned_release(self):
        reader="c"*40;digest="sha256:"+"d"*64
        body=f"/shadowops staging identity-consumer-reconcile tactics-of-matthias {INFRA} {reader} {IDENTITY} {digest}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.CONSUMER_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[mode]=reconcile","-f","inputs[project]=tactics-of-matthias",
            "-f",f"inputs[reader_sha]={reader}","-f",f"inputs[identity_sha]={IDENTITY}",
            "-f",f"inputs[identity_digest]={digest}","-f","inputs[confirm]=RECONCILE_REGISTERED_STAGING_CONSUMER")
        for invalid in (body+" extra",body.replace("tactics-of-matthias","pawn-action"),body.replace("reconcile","delete"),body.replace(INFRA,reader)):
            self.event["comment"]["body"]=invalid;call=Mock()
            with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_registered_backend_prepare_only_fixed_project(self):
        body=f"/shadowops staging backend-prepare tactics-of-matthias {INFRA} {IDENTITY}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.BACKEND_PREPARE_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[project]=tactics-of-matthias","-f",f"inputs[source_sha]={IDENTITY}",
            "-f","inputs[confirm]=PREPARE_REGISTERED_STAGING_BACKEND")
        for invalid in (body+" extra",body.replace("tactics-of-matthias","pawn-action"),body.replace("prepare","delete")):
            self.event["comment"]["body"]=invalid;call=Mock()
            with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_registered_backend_first_requires_exact_successful_prepare_run_id(self):
        body=f"/shadowops staging backend-first tactics-of-matthias {INFRA} {IDENTITY} 12345"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.BACKEND_FIRST_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[project]=tactics-of-matthias","-f",f"inputs[source_sha]={IDENTITY}","-f","inputs[prepare_run_id]=12345",
            "-f","inputs[confirm]=START_REGISTERED_STAGING_BACKEND_FIRST")
        for invalid in (body+" extra",body.replace("12345","0"),body.replace("tactics-of-matthias","pawn-action")):
            self.event["comment"]["body"]=invalid;call=Mock()
            with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_first_observation_dispatch_is_separate_from_mutating_first(self):
        body=f"/shadowops staging backend-first-observe tactical-shadowops {INFRA} {IDENTITY} 12345"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.BACKEND_FIRST_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[project]=tactical-shadowops","-f",f"inputs[source_sha]={IDENTITY}","-f","inputs[first_run_id]=12345",
            "-f","inputs[confirm]=OBSERVE_REGISTERED_STAGING_BACKEND_FIRST")
        for invalid in (body+" extra",body.replace("12345","0"),body.replace("tactical-shadowops","pawn-action")):
            self.event["comment"]["body"]=invalid;call=Mock()
            with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_registered_backend_mongo_dispatch_is_fixed_dedicated_candidate(self):
        body=f"/shadowops staging backend-mongo-prepare tactics-of-matthias {INFRA} {IDENTITY}"
        self.event["comment"]["body"]=body
        self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.BACKEND_MONGO_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[project]=tactics-of-matthias","-f",f"inputs[source_sha]={IDENTITY}",
            "-f","inputs[confirm]=CREATE_REGISTERED_STAGING_MONGO_CANDIDATE")
        for invalid in (body+" admin",body.replace("tactics-of-matthias","pawn-action"),body.replace(INFRA,"c"*40)):
            bad=copy.deepcopy(self.event)
            bad["comment"]["body"]=invalid
            with self.assertRaises(d.Blocked):
                d.dispatch(bad,self.env,NOW,Mock())

    def test_registered_backup_dispatch_has_distinct_confirm_and_staging_scope(self):
        body=f"/shadowops staging backend-backup-prepare tactical-shadowops {INFRA} {IDENTITY}"
        self.event["comment"]["body"]=body
        self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.BACKEND_MONGO_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[project]=tactical-shadowops","-f",f"inputs[source_sha]={IDENTITY}",
            "-f","inputs[confirm]=CREATE_REGISTERED_STAGING_BACKUP_READER")
        for invalid in (body+" admin",body.replace("tactical-shadowops","pawn-action"),body.replace(INFRA,"c"*40)):
            bad=copy.deepcopy(self.event)
            bad["comment"]["body"]=invalid
            with self.assertRaises(d.Blocked):
                d.dispatch(bad,self.env,NOW,Mock())

    def test_registered_backup_inspect_is_read_only_tactical_only(self):
        body=f"/shadowops staging backend-backup-inspect tactical-shadowops {INFRA} {IDENTITY}"
        self.event["comment"]["body"]=body
        self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.BACKEND_MONGO_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[project]=tactical-shadowops","-f",f"inputs[source_sha]={IDENTITY}",
            "-f","inputs[confirm]=OBSERVE_REGISTERED_STAGING_BACKUP_READER")
        for invalid in (body+" admin",body.replace("tactical-shadowops","tactics-of-matthias"),body.replace(INFRA,"c"*40)):
            bad=copy.deepcopy(self.event)
            bad["comment"]["body"]=invalid
            with self.assertRaises(d.Blocked):d.dispatch(bad,self.env,NOW,Mock())

    def test_registered_backend_plan_dispatch_is_fixed_read_only_mode(self):
        body=f"/shadowops staging backend-plan tactics-of-matthias {INFRA} {IDENTITY}"
        self.event["comment"]["body"]=body
        self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.BACKEND_PLAN_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[project]=tactics-of-matthias","-f",f"inputs[source_sha]={IDENTITY}",
            "-f","inputs[mode]=backend-plan","-f","inputs[confirm]=OBSERVE_REGISTERED_STAGING_BACKEND")
        for invalid in (body+" extra",body.replace("tactics-of-matthias","unreviewed"),body.replace(INFRA,"c"*40)):
            bad=copy.deepcopy(self.event)
            bad["comment"]["body"]=invalid
            with self.assertRaises(d.Blocked):
                d.dispatch(bad,self.env,NOW,Mock())

    def test_lifecycle_candidate_dispatch_exact_modes_only(self):
        for mode in ('verify','refresh','prepare'):
            body=f"/shadowops staging identity-lifecycle-v3-{mode} {INFRA} {IDENTITY}"
            self.event["comment"]["body"]=body
            self.current_comment["body"]=body
            call=Mock(side_effect=[self.event["issue"],self.current_comment,{"object":{"sha":INFRA}},None])
            d.dispatch(self.event,self.env,NOW,call)
            call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.LIFECYCLE_WORKFLOW}/dispatches",
                "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
                "-f",f"inputs[reader_sha]={IDENTITY}","-f",f"inputs[mode]={mode}",
                "-f","inputs[confirm]=COLLECT_STAGING_LIFECYCLE_V3_EVIDENCE")
        for body in (f"/shadowops staging identity-lifecycle-v3-deploy {INFRA} {IDENTITY}",
                     f"/shadowops staging identity-lifecycle-v3-refresh {INFRA} {IDENTITY};id"):
            self.event["comment"]["body"]=body
            call=Mock()
            with self.assertRaises(d.Blocked):
                d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_lifecycle_writer_dispatch_exact_backup_receipt(self):
        digest="c"*64
        body=f"/shadowops staging identity-lifecycle-role-writer {INFRA} {IDENTITY} 12345 {digest}"
        self.event["comment"]["body"]=body
        self.current_comment["body"]=body
        call=Mock(side_effect=[self.event["issue"],self.current_comment,{"object":{"sha":INFRA}},None])
        d.dispatch(self.event,self.env,NOW,call)
        call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.LIFECYCLE_PLAN_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f",f"inputs[reader_sha]={IDENTITY}","-f","inputs[evidence_run]=12345",
            "-f",f"inputs[backup_sha256]={digest}","-f","inputs[confirm]=CREATE_STAGING_LIFECYCLE_WRITER")
        for invalid in (body+" extra",body.replace("12345","0"),body.replace(digest,"invalid"),body.replace("role-writer","role-activate")):
            self.event["comment"]["body"]=invalid
            with self.assertRaises(d.Blocked):
                d.authorize(self.event,self.env,NOW)

    def test_lifecycle_role_plan_dispatch_fixed_no_mutation(self):
        body=f"/shadowops staging identity-lifecycle-role-plan {INFRA}"
        self.event["comment"]["body"]=body
        self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.LIFECYCLE_PLAN_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[confirm]=OBSERVE_STAGING_LIFECYCLE_ROLES")
        for suffix in (" extra", ";id"):
            self.event["comment"]["body"]=body+suffix
            call=Mock()
            with self.assertRaises(d.Blocked):
                d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_lifecycle_role_prepare_requires_exact_distinct_command(self):
        body=f"/shadowops staging identity-lifecycle-role-prepare {INFRA}"
        self.event["comment"]["body"]=body
        self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.LIFECYCLE_PLAN_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[confirm]=CREATE_STAGING_LIFECYCLE_ROLE_DEFINITIONS")
        for invalid in (body+" extra",body.replace(INFRA,"c"*40),body.replace("staging","production")):
            bad=copy.deepcopy(self.event)
            bad["comment"]["body"]=invalid
            with self.assertRaises(d.Blocked):d.dispatch(bad,self.env,NOW,Mock())

    def test_lifecycle_candidate_principals_requires_exact_distinct_command(self):
        body=f"/shadowops staging identity-lifecycle-role-principals {INFRA}"
        self.event["comment"]["body"]=body
        self.current_comment["body"]=body
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.LIFECYCLE_PLAN_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f","inputs[confirm]=CREATE_STAGING_LIFECYCLE_CANDIDATE_PRINCIPALS")
        for invalid in (body+" writer",body.replace(INFRA,"c"*40),body.replace("staging","production")):
            bad=copy.deepcopy(self.event)
            bad["comment"]["body"]=invalid
            with self.assertRaises(d.Blocked):d.dispatch(bad,self.env,NOW,Mock())

    def test_pawn_presence_dispatch_has_exact_fixed_workflow(self):
        release = "c"*16
        self.event["comment"]["body"] = f"/shadowops staging pawn-presence-verify {INFRA} {IDENTITY} {release}"
        self.current_comment["body"] = self.event["comment"]["body"]
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.PRESENCE_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f",f"inputs[identity_sha]={IDENTITY}","-f",f"inputs[pawn_release]={release}",
            "-f","inputs[confirm]=VERIFY_PAWN_STAGING_PRESENCE")

    def test_pawn_presence_rejects_noncanonical_release_or_extra_arguments(self):
        for suffix in ("x"*16,"a"*16+" extra","a"*40):
            self.event["comment"]["body"] = f"/shadowops staging pawn-presence-verify {INFRA} {IDENTITY} {suffix}"
            call=Mock()
            with self.assertRaises(d.Blocked):
                d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_upgrade_dispatch_has_exact_pair_fixed_workflow(self):
        old_digest="sha256:"+"1"*64
        new_digest="sha256:"+"2"*64
        new_sha="c"*40
        self.event["comment"]["body"]=f"/shadowops staging identity-upgrade {INFRA} {IDENTITY} {old_digest} {new_sha} {new_digest}"
        self.current_comment["body"]=self.event["comment"]["body"]
        d.dispatch(self.event,self.env,NOW,self.call)
        self.call.assert_called_with("--method","POST",f"repos/{d.REPO}/actions/workflows/{d.UPGRADE_WORKFLOW}/dispatches",
            "-f","ref=main","-f","inputs[request_id]=456","-f",f"inputs[infra_sha]={INFRA}",
            "-f",f"inputs[old_sha]={IDENTITY}","-f",f"inputs[old_digest]={old_digest}",
            "-f",f"inputs[new_sha]={new_sha}","-f",f"inputs[new_digest]={new_digest}",
            "-f","inputs[confirm]=UPGRADE_REGISTERED_STAGING_IMAGE")

    def test_upgrade_rejects_bad_pair_and_extra_command(self):
        digest="sha256:"+"1"*64
        for body in (f"/shadowops staging identity-upgrade {INFRA} {IDENTITY} {digest} {IDENTITY} {digest}",
                     f"/shadowops staging identity-upgrade {INFRA} {IDENTITY} {digest} {'c'*40} sha256:{'2'*64};id"):
            self.event["comment"]["body"]=body
            call=Mock()
            with self.assertRaises(d.Blocked):
                d.dispatch(self.event,self.env,NOW,call)
            call.assert_not_called()

    def test_env_rejections_do_not_call_api(self):
        for key, value in [("DISPATCH_ISSUE",""), ("DISPATCH_ISSUE","124"), ("GITHUB_RUN_ATTEMPT","2"),
                           ("GITHUB_ACTOR","attacker"), ("GITHUB_TRIGGERING_ACTOR","attacker"),
                           ("GITHUB_REF","refs/heads/test"), ("GITHUB_REPOSITORY_ID","99"),
                           ("GITHUB_SHA","c"*40), ("GITHUB_EVENT_NAME","issues")]:
            with self.subTest(key=key, value=value):
                call = Mock()
                with self.assertRaises(d.Blocked):
                    d.dispatch(self.event, dict(self.env, **{key:value}), NOW, call)
                call.assert_not_called()

    def test_event_rejections_do_not_call_api(self):
        mutations = [
            ("action", None, "edited"), ("sender","id",99), ("repository","id",99),
            ("issue","pull_request",{}), ("issue","state","closed"), ("issue","number",999),
            ("issue","user",{"id":99,"login":d.OWNER,"type":"User"}),
            ("comment","user",{"id":99,"login":d.OWNER,"type":"User"}),
            ("comment","author_association","COLLABORATOR"), ("comment","updated_at","2026-12-23T21:24:01Z"),
            ("comment","body",self.event["comment"]["body"]+"\n echo hacked"),
            ("comment","body",f"/shadowops production identity-probe {INFRA} {IDENTITY}"),
            ("comment","body",f"/shadowops staging arbitrary {INFRA} {IDENTITY}"),
        ]
        for key, subkey, value in mutations:
            with self.subTest(key=key, subkey=subkey, value=value):
                event = copy.deepcopy(self.event)
                if subkey is None:
                    event[key] = value
                else:
                    event[key][subkey] = value
                call = Mock()
                with self.assertRaises(d.Blocked):
                    d.dispatch(event, self.env, NOW, call)
                call.assert_not_called()

    def test_stale_event(self):
        with self.assertRaises(d.Blocked):
            d.dispatch(self.event, self.env, NOW+dt.timedelta(minutes=15), self.call)
        self.call.assert_not_called()

    def test_live_comment_changed_no_post(self):
        self.current_comment["body"] = "withdrawn"
        with self.assertRaises(d.Blocked):
            d.dispatch(self.event, self.env, NOW, self.call)
        self.assertEqual(self.call.call_count, 2)

    def test_main_advanced_no_post(self):
        self.call.side_effect = [self.event["issue"], self.current_comment, {"object":{"sha":"c"*40}}]
        with self.assertRaises(d.Blocked):
            d.dispatch(self.event, self.env, NOW, self.call)
        self.assertEqual(self.call.call_count, 3)

    def test_ambiguous_dispatch_not_retried(self):
        self.call.side_effect = [self.event["issue"], self.current_comment, {"object":{"sha":INFRA}}, TimeoutError()]
        with self.assertRaises(TimeoutError):
            d.dispatch(self.event, self.env, NOW, self.call)
        self.assertEqual(self.call.call_count, 4)

    def test_probe_exact_release(self):
        env = dict(self.env, GITHUB_EVENT_NAME="workflow_dispatch", REQUEST_ID="456", INFRA_SHA=INFRA, IDENTITY_SHA=IDENTITY)
        release = {"service":"shadowops-identity", "environment":"staging","source_sha":IDENTITY}
        self.assertIn("STAGING_DISPATCH_PROBE_OK", d.probe(env, lambda: release))
        with self.assertRaises(d.Blocked):
            d.probe(env, lambda: dict(release, environment="production"))
        read = Mock()
        with self.assertRaises(d.Blocked):
            d.probe(dict(env, INFRA_SHA="c"*40), read)
        read.assert_not_called()

    def test_workflow_guard_and_permissions(self):
        root = Path(__file__).resolve().parents[1] / ".github/workflows"
        dispatcher = (root / "staging-dispatcher.yml").read_text()
        probe = (root / "staging-dispatch-probe.yml").read_text()
        for guard in ["github.event.sender.id == 12677236", "github.event.comment.user.id == 12677236",
                      "github.event.issue.user.id == 12677236", "github.event.issue.state == 'open'",
                      "!github.event.issue.pull_request", "vars.SHADOWOPS_STAGING_DISPATCH_ISSUE != ''",
                      "github.run_attempt == '1'", "types: [created]", "actions: write"]:
            self.assertIn(guard, dispatcher)
        for workflow in [dispatcher, probe]:
            self.assertNotIn("secrets.", workflow)
            self.assertNotIn("environment: staging", workflow)
            self.assertIn("persist-credentials: false", workflow)
        self.assertNotIn("actions: write", probe)
        self.assertIn("permissions: {}", dispatcher)
        self.assertEqual(dispatcher.count("startsWith(github.event.comment.body,"),1)
        self.assertIn("startsWith(github.event.comment.body, '/shadowops staging ')",dispatcher)
        for guard in ("github.repository_id == '1421049151'","github.actor == 'evilsysadmin'",
                      "github.triggering_actor == 'evilsysadmin'","github.event.comment.author_association == 'OWNER'",
                      "github.event.issue.author_association == 'OWNER'","github.ref == 'refs/heads/main'",
                      "format('{0}', github.event.issue.number) == vars.SHADOWOPS_STAGING_DISPATCH_ISSUE"):
            self.assertIn(guard,dispatcher)
        self.assertIn("python3 -B scripts/staging_dispatch.py dispatch",dispatcher)

    def test_owner_namespace_does_not_authorize_an_unknown_operation(self):
        body=f"/shadowops staging arbitrary-root {INFRA} {IDENTITY}"
        self.event["comment"]["body"]=body;self.current_comment["body"]=body
        call=Mock()
        with self.assertRaises(d.Blocked):d.dispatch(self.event,self.env,NOW,call)
        call.assert_not_called()


if __name__ == "__main__":
    unittest.main()
