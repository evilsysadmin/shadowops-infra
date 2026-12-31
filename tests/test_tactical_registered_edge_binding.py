from pathlib import Path
import base64
import json
import sys
import unittest
from unittest.mock import MagicMock, Mock, patch
from types import SimpleNamespace as NS
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import tactical_registered_edge_binding as edge

CREDENTIAL="tsc1_"+"a"*43
OTHER="tsc1_"+"b"*43
SOURCE="a"*40
DEPLOY="12345678-1234-4234-8234-123456789abc"
ROOT=Path(__file__).resolve().parents[1]

def fixture(keys):
    return {"deployment_configs":{"production":{"env_vars":{k:{"type":"secret_text"} for k in keys}}},
            "canonical_deployment":{"id":DEPLOY}}

class Binding(unittest.TestCase):
    def setUp(self):
        self.client=Mock()
        self.fence=Mock()
        self.custody=Mock(return_value=CREDENTIAL)
        self.origin=Mock(return_value=True)
        self.before=fixture([edge.pages.KEY])
        self.after=fixture([edge.pages.KEY,edge.pages.SAVE_KEY])
        p=patch.multiple(edge.pages,
            require_private=Mock(side_effect=[self.before,self.before,self.after]),
            require_existing_binding=Mock(side_effect=lambda p:p),
            audit_canonical_release=Mock(),
            smoke_guest=Mock(),
            actual_alias_hosts=Mock(return_value=["fixture.pages.dev"]),
            project_path=Mock(return_value="/accounts/fixture/pages/projects/tactical-staging"))
        self.addCleanup(p.stop);p.start()
        p=patch.object(edge.pages.readiness,"inspect",return_value={"domain":"present","dns":"present"})
        self.addCleanup(p.stop);p.start()

    def bind(self):
        return edge.bind(self.client,source=SOURCE,credential=CREDENTIAL,custody=self.custody,
                         fence=self.fence,origin=self.origin)

    def test_create_only_exact_secret_and_no_public_auth_claim(self):
        result=self.bind()
        self.assertEqual(result,{"binding":"created","writes":1,"authenticated_verified":False,"canonical_id":DEPLOY})
        self.client.write.assert_called_once_with("PATCH","/accounts/fixture/pages/projects/tactical-staging",
           {"deployment_configs":{"production":{"env_vars":{edge.pages.SAVE_KEY:{"type":"secret_text","value":CREDENTIAL}}}}})
        self.assertEqual(self.custody.call_count,2)

    def test_existing_binding_is_never_overwritten(self):
        edge.pages.require_private.side_effect=[self.after,self.after]
        self.assertEqual(self.bind(),{"binding":"present","writes":0,"authenticated_verified":False,"canonical_id":DEPLOY})
        self.client.write.assert_not_called()

    def test_failed_proof_or_custody_stops_before_write(self):
        self.origin.return_value=False
        with self.assertRaises(edge.Blocked):self.bind()
        self.client.write.assert_not_called()
        self.origin.return_value=True;self.custody.return_value=OTHER
        edge.pages.require_private.side_effect=[self.before,self.before]
        with self.assertRaises(edge.Blocked):self.bind()
        self.client.write.assert_not_called()

    def test_ambiguous_patch_is_not_replayed(self):
        self.client.write.side_effect=RuntimeError("provider private bytes")
        with self.assertRaisesRegex(edge.Blocked,"binding-unverified"):
            self.bind()
        self.client.write.assert_called_once()

    def test_identity_drop_detected_without_second_write(self):
        edge.pages.require_private.side_effect=[self.before,self.before,fixture([edge.pages.SAVE_KEY])]
        with self.assertRaises(edge.Blocked):self.bind()
        self.client.write.assert_called_once()

class Custody(unittest.TestCase):
    def test_exact_owned_secret_and_no_malformed_output(self):
        vault=Mock(project=edge.PROJECT,root=ROOT,vault="fixture");vault.spec={"vault_secret":"fixture"}
        bundle={"schema_version":1,"project":edge.PROJECT,"environment":"staging",
                "mongo_uri":"mongodb+srv://fixture:fixture@cluster.example.mongodb.net/shadowops_tactical_staging?tls=true&authSource=admin&retryWrites=true&w=majority",
                "save_service_credential":CREDENTIAL,"tunnel_token":"x"*60}
        def set_value(value,ident="owned"):
            vault.reader.get_secret_bundle_by_name.return_value=NS(data=NS(secret_id=ident,
                secret_bundle_content=NS(content=base64.b64encode(value).decode())))
        set_value(json.dumps(bundle).encode())
        self.assertEqual(edge.read_credential(vault,"owned",Mock()),CREDENTIAL)
        set_value(b'{"x":1,"x":2}')
        with self.assertRaises(edge.Blocked):edge.read_credential(vault,"owned",Mock())
        set_value(json.dumps(bundle).encode(),ident="foreign")
        with self.assertRaises(edge.Blocked):edge.read_credential(vault,"owned",Mock())

    def test_origin_requires_exact_empty_response_and_no_writes(self):
        opener=MagicMock()
        res=opener.open.return_value.__enter__.return_value
        res.status=200;res.headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Content-Type":"application/json"}
        res.read.return_value=b'{"status":"empty","revision":0}'
        self.assertTrue(edge.verify_origin(CREDENTIAL,opener=opener))
        req=opener.open.call_args.args[0]
        self.assertEqual(req.full_url,edge.HOST+"/api/save")
        self.assertEqual(req.get_method(),"GET")
        self.assertEqual(req.get_header("Authorization"),"Bearer "+CREDENTIAL)
        self.assertEqual(uuid.UUID(req.get_header("X-tactical-subject")).version,4)
        res.read.return_value=b'{"status":"available","revision":1,"snapshot":{}}'
        with self.assertRaises(edge.Blocked):edge.verify_origin(CREDENTIAL,opener=opener)
        res.read.return_value=b'{"status":"empty","revision":false}'
        with self.assertRaises(edge.Blocked):edge.verify_origin(CREDENTIAL,opener=opener)

class Admission(unittest.TestCase):
    def setUp(self):
        import datetime as dt
        import staging_dispatch as d
        import project_registered_backend_journal as j
        self.now=dt.datetime.fromisoformat("2026-12-29T10:00:00+00:00")
        self.infra="1"*40;self.old="2"*40
        self.env={"GITHUB_REPOSITORY":d.REPO,"GITHUB_REPOSITORY_ID":str(d.REPO_ID),
                  "GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch",
                  "GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":self.infra,"PROJECT":edge.PROJECT,
                  "GITHUB_ACTOR":j.BOT,"GITHUB_TRIGGERING_ACTOR":j.BOT,
                  "SHADOWOPS_LOCKED_ONBOARDING_ENABLED":"enabled","REQUEST_ID":"456",
                  "DISPATCH_ISSUE":"123","INFRA_SHA":self.infra,"SOURCE_SHA":SOURCE,"DNS_RUN_ID":"555"}
        owner={"id":d.OWNER_ID,"login":d.OWNER,"type":"User"}
        bot={"id":j.BOT_ID,"login":j.BOT,"type":"Bot"}
        pre="repos/"+d.REPO;issue_url="https://api.github.com/"+pre+"/issues/123"
        def comment(ident,time,body):
            return {"id":ident,"user":owner,"issue_url":issue_url,"author_association":"OWNER",
                    "created_at":time,"updated_at":time,"body":body}
        self.rows={
            pre+"/issues/123":{"state":"open","author_association":"OWNER","user":owner},
            pre+"/issues/comments/456":comment(456,"2026-12-29T09:59:00Z",
                 f"/shadowops staging backend-edge-bind {edge.PROJECT} {self.infra} {SOURCE} 555"),
            pre+"/git/ref/heads/main":{"object":{"sha":self.infra}},
            "repos/evilsysadmin/"+edge.PROJECT:{"id":edge.backend.target(edge.PROJECT)["source_repository_id"],
                  "full_name":"evilsysadmin/"+edge.PROJECT,"private":False,"default_branch":"main"},
            "repos/evilsysadmin/"+edge.PROJECT+"/git/ref/heads/main":{"object":{"sha":SOURCE}},
            pre+"/actions/runs/555":{"id":555,"display_title":"Registered backend DNS tactical-shadowops 777",
                "status":"completed","conclusion":"success","run_attempt":1,"event":"workflow_dispatch",
                "path":".github/workflows/project-registered-backend-dns.yml","head_branch":"main",
                "head_sha":self.old,"repository":{"id":d.REPO_ID},"head_repository":{"id":d.REPO_ID},
                "actor":bot,"triggering_actor":bot,"created_at":"2026-12-29T09:45:00Z",
                "updated_at":"2026-12-29T09:50:00Z"},
            pre+"/issues/comments/777":comment(777,"2026-12-29T09:44:00Z",
                f"/shadowops staging backend-dns-recover {edge.PROJECT} {self.old} {SOURCE} 333"),
            pre+"/actions/runs/555/jobs?per_page=100":{"total_count":1,"jobs":[
                {"name":"dns","run_id":555,"status":"completed","conclusion":"success"}]}
        }
        self.pre=pre
    def admit(self,anc=True):
        return edge.admitted(self.env,call=self.rows.__getitem__,now=self.now,ancestry=lambda a,b:anc)
    def test_exact_owner_current_main_and_verified_dns_job(self):
        self.assertEqual(self.admit(),("456",self.infra,SOURCE,"555"))
        with self.assertRaises(edge.Blocked):self.admit(False)
        self.rows[self.pre+"/actions/runs/555/jobs?per_page=100"]["jobs"][0]["conclusion"]="failure"
        with self.assertRaises(edge.Blocked):self.admit()
    def test_failed_or_foreign_dns_never_admitted(self):
        run=self.rows[self.pre+"/actions/runs/555"]
        for key,bad in (("conclusion","failure"),("run_attempt",2),("head_branch","other"),("actor",{"id":1})):
            before=run[key]
            run[key]=bad
            with self.assertRaises(edge.Blocked):self.admit()
            run[key]=before
        foreign="f"*40
        self.rows[self.pre+"/issues/comments/777"]["body"]=self.rows[self.pre+"/issues/comments/777"]["body"].replace(SOURCE,foreign)
        self.rows["repos/evilsysadmin/"+edge.PROJECT+"/compare/"+foreign+"..."+SOURCE+"?per_page=1"]={"status":"diverged"}
        with self.assertRaises(edge.Blocked):self.admit()
    def test_frontend_descendant_requires_unchanged_complete_backend_tree(self):
        old="3"*40
        self.rows[self.pre+"/issues/comments/777"]["body"]=self.rows[self.pre+"/issues/comments/777"]["body"].replace(SOURCE,old)
        pre="repos/evilsysadmin/"+edge.PROJECT
        self.rows[pre+"/compare/"+old+"..."+SOURCE+"?per_page=1"]={
            "status":"ahead","ahead_by":7,"behind_by":0,"base_commit":{"sha":old},"merge_base_commit":{"sha":old}}
        fixture=[{"path":p,"mode":m,"type":kind,"sha":str(i+1)*40}
                 for i,(p,(m,kind)) in enumerate(edge.API_TREE_PATHS.items())]
        self.rows[pre+"/git/trees/"+old+"?recursive=1"]={"tree":fixture,"truncated":False}
        current={"tree":[dict(r) for r in fixture]+[{"path":"public/new.webp","type":"blob","mode":"100644","sha":"f"*40}],"truncated":False}
        self.rows[pre+"/git/trees/"+SOURCE+"?recursive=1"]=current
        self.assertEqual(self.admit(),("456",self.infra,SOURCE,"555"))
        current["truncated"]=True
        with self.assertRaises(edge.Blocked):self.admit()
        current["truncated"]=False
        current["tree"][0]["sha"]="a"*40
        with self.assertRaisesRegex(edge.Blocked,"backend-contract-changed"):self.admit()
    def test_shared_campaign_chapters_are_backend_inputs(self):
        old="3"*40;pre="repos/evilsysadmin/"+edge.PROJECT
        self.rows[pre+"/compare/"+old+"..."+SOURCE+"?per_page=1"]={
            "status":"ahead","ahead_by":1,"behind_by":0,"base_commit":{"sha":old},"merge_base_commit":{"sha":old}}
        fixture=[{"path":p,"mode":m,"type":kind,"sha":str(i+1)*40} for i,(p,(m,kind)) in enumerate(edge.API_TREE_PATHS.items())]
        chapter={"path":"src/campaignChapters.js","type":"blob","mode":"100644","sha":"c"*40}
        before={"tree":[dict(r) for r in fixture],"truncated":False}
        after={"tree":[dict(r) for r in fixture]+[dict(chapter)],"truncated":False}
        self.rows[pre+"/git/trees/"+old+"?recursive=1"]=before
        self.rows[pre+"/git/trees/"+SOURCE+"?recursive=1"]=after
        with self.assertRaisesRegex(edge.Blocked,"backend-contract-changed"):edge.backend_lineage(self.rows.__getitem__,old,SOURCE)
        before["tree"].append(dict(chapter))
        self.assertTrue(edge.backend_lineage(self.rows.__getitem__,old,SOURCE))
        after["tree"][-1]["sha"]="d"*40
        with self.assertRaisesRegex(edge.Blocked,"backend-contract-changed"):edge.backend_lineage(self.rows.__getitem__,old,SOURCE)
        after["tree"].pop()
        with self.assertRaisesRegex(edge.Blocked,"backend-contract-changed"):edge.backend_lineage(self.rows.__getitem__,old,SOURCE)

    def test_disabled_gate_or_advanced_game_stops(self):
        self.env["SHADOWOPS_LOCKED_ONBOARDING_ENABLED"]=""
        with self.assertRaises(edge.Blocked):self.admit()
        self.env["SHADOWOPS_LOCKED_ONBOARDING_ENABLED"]="enabled"
        prefix="repos/evilsysadmin/"+edge.PROJECT
        self.rows[prefix+"/git/ref/heads/main"]["object"]["sha"]="f"*40
        self.rows[prefix+"/compare/"+SOURCE+"..."+("f"*40)+"?per_page=1"]={"status":"diverged"}
        with self.assertRaises(edge.Blocked):self.admit()
    def test_pinned_frontend_can_stay_deployed_after_compatible_main_advance(self):
        newest="f"*40;prefix="repos/evilsysadmin/"+edge.PROJECT
        self.rows[prefix+"/git/ref/heads/main"]["object"]["sha"]=newest
        self.rows[prefix+"/compare/"+SOURCE+"..."+newest+"?per_page=1"]={"status":"ahead","ahead_by":1,"behind_by":0,
            "base_commit":{"sha":SOURCE},"merge_base_commit":{"sha":SOURCE}}
        fixture=[{"path":p,"mode":m,"type":kind,"sha":str(i+1)*40} for i,(p,(m,kind)) in enumerate(edge.API_TREE_PATHS.items())]
        self.rows[prefix+"/git/trees/"+SOURCE+"?recursive=1"]={"tree":fixture,"truncated":False}
        self.rows[prefix+"/git/trees/"+newest+"?recursive=1"]={"tree":[dict(r) for r in fixture],"truncated":False}
        self.assertEqual(self.admit(),("456",self.infra,SOURCE,"555"))
        self.rows[prefix+"/git/trees/"+newest+"?recursive=1"]["tree"][0]["sha"]="c"*40
        with self.assertRaises(edge.Blocked):self.admit()

class Pin(unittest.TestCase):
    def test_exact_canonical_deployment_and_secret_metadata_fence(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            env={"RUNNER_TEMP":tmp}
            expected=("456","b"*40,SOURCE,"555")
            edge.save_pin(env,{"canonical_id":DEPLOY},expected)
            result=fixture([edge.pages.KEY,edge.pages.SAVE_KEY])
            with patch.object(edge.pages,"require_private",return_value=result), \
                 patch.object(edge.pages,"require_existing_binding",side_effect=lambda x:x), \
                 patch.object(edge.pages,"audit_canonical_release",return_value=SOURCE):
                self.assertTrue(edge.recheck_publish(env,admit=lambda _:expected,make_client=Mock()))
                result["canonical_deployment"]["id"]="99999999-1234-4234-8234-123456789abc"
                with self.assertRaises(edge.Blocked):edge.recheck_publish(env,admit=lambda _:expected,make_client=Mock())
