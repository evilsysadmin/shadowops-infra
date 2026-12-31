"""Offline create-only registered staging Mongo candidate tests."""
import copy
import datetime as dt
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import project_registered_backend_mongo as m
import staging_dispatch as d

PROJECT_ID="a"*24
HOST="sample.mongodb.net"
CLUSTER="Cluster0"
PREFIX="/api/atlas/v2/groups/"+PROJECT_ID
OLD={"runtime-old","inventory-old","backup-old"}
URIS=[f"mongodb+srv://{name}:fixture-test-password-2026@{HOST}/shadowops_identity_staging?tls=true&authSource=admin" for name in sorted(OLD)]
INFRA="a"*40
SOURCE="b"*40
NOW=dt.datetime(2026,12,25,tzinfo=dt.timezone.utc)
STAMP="2026-12-24T23:59:00Z"


class Store:
    def __init__(self):self.bundle=None;self.writes=0;self.ambiguous=False
    def load(self):return copy.deepcopy(self.bundle)
    def create(self,bundle):
        assert self.bundle is None
        self.bundle=copy.deepcopy(bundle)
        self.writes+=1
        if self.ambiguous:raise RuntimeError("ambiguous create")


class Atlas:
    def __init__(self,store):
        self.store=store
        self.calls=[]
        self.rows=[{"name":CLUSTER,"groupId":PROJECT_ID,"connectionStrings":{"standardSrv":"mongodb+srv://"+HOST}}]
        self.users={name:{"username":name,"databaseName":"admin","groupId":PROJECT_ID,
                         "roles":[{"databaseName":"shadowops_identity_staging","roleName":"read"}],
                         "scopes":[{"name":CLUSTER,"type":"CLUSTER"}]} for name in OLD}
        self.ambiguous=False
        self.drift=False
        self.incomplete=False
    def request(self,method,path,body=None,allow_missing=False):
        self.calls.append((method,path))
        if method=="GET":
            if path==PREFIX+"/clusters":
                return {"results":copy.deepcopy(self.rows),"totalCount":len(self.rows)+int(self.incomplete)}
            assert path.startswith(PREFIX+"/databaseUsers/admin/")
            name=path.rsplit("/",1)[-1]
            return copy.deepcopy(self.users.get(name))
        assert method=="POST" and path==PREFIX+"/databaseUsers", (method,path)
        assert self.store.bundle is not None
        row=self.store.bundle["credential"]
        assert body["username"]==row["username"] and body["password"]==row["password"]
        assert body["roles"]==[{"databaseName":"shadowops_tactics_staging","roleName":"readWrite"}]
        assert body["scopes"]==[{"name":CLUSTER,"type":"CLUSTER"}]
        assert body["username"] not in self.users
        self.users[body["username"]]={k:copy.deepcopy(v) for k,v in body.items() if k!="password"}
        if self.drift:self.users[next(iter(OLD))]["roles"].append({"databaseName":"admin","roleName":"read"})
        if self.ambiguous:raise RuntimeError("ambiguous Atlas response")
        return {}


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.store=Store()
        self.atlas=Atlas(self.store)
        self.fence=Mock()
    def ensure(self,**kwargs):
        return m.ensure(self.atlas,PROJECT_ID,URIS,self.store,fence=self.fence,pause=lambda _:None,**kwargs)
    def test_exact_create_and_zero_write_replay(self):
        old=copy.deepcopy(self.atlas.users)
        result=self.ensure()
        self.assertEqual(result["writes"],2)
        self.assertFalse(result["effective_privileges_verified"])
        self.assertFalse(result["deployment_authorized"])
        self.assertEqual({name:self.atlas.users[name] for name in OLD},old)
        self.assertEqual(self.ensure()["writes"],0)
        self.assertEqual(self.store.writes,1)
        self.assertEqual(sum(method=="POST" for method,_ in self.atlas.calls),1)
        self.assertTrue(all(method in ("GET","POST") for method,_ in self.atlas.calls))
        for value in (self.store.bundle["credential"]["username"],self.store.bundle["credential"]["password"],HOST,PROJECT_ID):
            self.assertNotIn(value,str(result))
        self.assertTrue(m.backend.valid_mongo_uri(m.private_uri(self.store.bundle),"shadowops_tactics_staging"))
    def test_candidate_can_be_observed_without_any_write(self):
        self.assertIsNone(m.read_verified_candidate(self.atlas,PROJECT_ID,URIS,self.store,fence=self.fence))
        self.assertEqual(self.store.writes,0)
        self.ensure()
        before=(self.store.writes,len(self.atlas.calls))
        self.assertEqual(m.read_verified_candidate(self.atlas,PROJECT_ID,URIS,self.store,fence=self.fence),self.store.bundle)
        self.assertEqual(self.store.writes,before[0])
        self.assertTrue(all(method=="GET" for method,_ in self.atlas.calls[before[1]:]))
        self.atlas.users[self.store.bundle["credential"]["username"]]["roles"].append({"databaseName":"admin","roleName":"read"})
        with self.assertRaises(m.MongoBlocked):
            m.read_verified_candidate(self.atlas,PROJECT_ID,URIS,self.store,fence=self.fence)
        self.assertEqual(sum(method=="POST" for method,_ in self.atlas.calls),1)
    def test_backend_plan_observes_live_candidate_and_identity_without_export(self):
        self.ensure()
        before=(self.store.writes,len(self.atlas.calls))
        self.store.vault="fixture-vault-id"
        self.store.compartment="fixture-compartment-id"
        env={"IDENTITY_ATLAS_PROJECT_ID":PROJECT_ID,"ATLAS_API_PUBLIC_KEY":"fixture-key",
             "ATLAS_API_PRIVATE_KEY":"fixture-secret",**dict(zip(m.URI_KEYS,URIS))}
        identity=Mock(return_value={"project":m.PROJECT,"status":"absent","version":1,"changed":False,"activation":"not-verified"})
        with patch("oci_control_plane.config_from_env",return_value={"region":"eu-frankfurt-1"}):
            result=m.plan.custody_observation(env,"456",self.fence,sdk=Mock(),
                factory=lambda *_:self.atlas,store_factory=lambda *_:self.store,identity_observe=identity)
        self.assertEqual(result,{"mongo_custody":"metadata-exact","identity_custody":"absent"})
        self.assertTrue(all(method=="GET" for method,_ in self.atlas.calls[before[1]:]))
        self.assertEqual(self.store.writes,before[0])
        self.assertNotIn(self.store.bundle["credential"]["password"],str(result))
        self.assertNotIn(HOST,str(result))
    def test_candidate_readback_drift_refused(self):
        self.ensure()
        old=copy.deepcopy(self.store.bundle)
        altered=copy.deepcopy(old)
        altered["credential"]["password"]="z"*43
        self.store.load=Mock(side_effect=[old,altered])
        with self.assertRaises(m.MongoBlocked):
            m.read_verified_candidate(self.atlas,PROJECT_ID,URIS,self.store,fence=self.fence)
        self.assertEqual(sum(method=="POST" for method,_ in self.atlas.calls),1)
    def test_ambiguous_vault_and_atlas_recover_without_overwrite(self):
        self.store.ambiguous=True
        with self.assertRaises(m.PhaseBlocked):self.ensure()
        self.assertEqual(len(self.atlas.users),3)
        self.store.ambiguous=False
        self.atlas.ambiguous=True
        with self.assertRaises(m.PhaseBlocked):self.ensure()
        self.assertEqual(len(self.atlas.users),4)
        self.atlas.ambiguous=False
        self.assertEqual(self.ensure()["writes"],0)
        self.assertEqual(self.store.writes,1)
        self.assertEqual(sum(method=="POST" for method,_ in self.atlas.calls),1)
    def test_wrong_cluster_or_incomplete_inventory_never_create(self):
        self.atlas.incomplete=True
        with self.assertRaises(m.MongoBlocked):self.ensure()
        self.atlas.incomplete=False
        self.atlas.rows[0]["connectionStrings"]["standardSrv"]="mongodb+srv://other.mongodb.net"
        with self.assertRaises(m.MongoBlocked):self.ensure()
        self.assertIsNone(self.store.bundle)
        self.assertEqual(len(self.atlas.users),3)
    def test_scope_and_labels_drift_block_no_patch(self):
        self.ensure()
        user=self.store.bundle["credential"]["username"]
        self.atlas.users[user]["roles"].append({"databaseName":"admin","roleName":"readWriteAnyDatabase"})
        with self.assertRaises(m.MongoBlocked):self.ensure()
        self.atlas.users[user]["roles"]=[{"databaseName":"shadowops_tactics_staging","roleName":"readWrite"}]
        self.atlas.users[user]["labels"]=[]
        with self.assertRaises(m.MongoBlocked):self.ensure()
        self.assertEqual(sum(method=="POST" for method,_ in self.atlas.calls),1)
    def test_other_project_and_tampered_custody_refused(self):
        with self.assertRaises(m.MongoBlocked):self.ensure(project="pawn-action")
        self.assertEqual(self.atlas.calls,[])
        self.ensure()
        self.store.bundle["database"]="shadowops_identity_staging"
        with self.assertRaises(m.MongoBlocked):self.ensure()
        self.assertEqual(sum(method=="POST" for method,_ in self.atlas.calls),1)
    def test_old_user_role_drift_aborts_receipt(self):
        self.atlas.drift=True
        with self.assertRaises(m.MongoBlocked):self.ensure()
        self.assertEqual(sum(method=="POST" for method,_ in self.atlas.calls),1)
    def test_source_fence_before_user_creation(self):
        self.fence.side_effect=[None,None,ValueError("source changed")]
        with self.assertRaises(ValueError):self.ensure()
        self.assertEqual(len(self.atlas.users),3)
        self.assertEqual(sum(method=="POST" for method,_ in self.atlas.calls),0)
    def test_image_rejected_before_provider_access(self):
        with self.assertRaises(m.MongoBlocked):
            m.operate({key:"x" for key in ("IDENTITY_ATLAS_PROJECT_ID","ATLAS_API_PUBLIC_KEY","ATLAS_API_PRIVATE_KEY",
                      *m.URI_KEYS,"OCI_TENANCY_OCID","OCI_USER_OCID","OCI_FINGERPRINT","OCI_PRIVATE_KEY")},Mock(),
                      admit=lambda env:("456",INFRA,SOURCE),image=lambda source:{"status":"blocked"},
                      factory=Mock(side_effect=AssertionError("provider opened")),
                      vault=Mock(side_effect=AssertionError("vault opened")))


class AdmissionTests(unittest.TestCase):
    def fixture(self):
        owner={"id":d.OWNER_ID,"login":d.OWNER,"type":"User"}
        env={"GITHUB_REPOSITORY":d.REPO,"GITHUB_REPOSITORY_ID":str(d.REPO_ID),"GITHUB_REF":"refs/heads/main",
             "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":INFRA,
             "GITHUB_ACTOR":"github-actions[bot]","GITHUB_TRIGGERING_ACTOR":"github-actions[bot]",
             "REQUEST_ID":"456","DISPATCH_ISSUE":"123","INFRA_SHA":INFRA,"SOURCE_SHA":SOURCE,
             "PROJECT":m.PROJECT,"CONFIRM":m.CONFIRM}
        issue={"state":"open","number":123,"user":owner,"author_association":"OWNER"}
        comment={"id":456,"user":owner,"author_association":"OWNER","created_at":STAMP,"updated_at":STAMP,
                 "issue_url":"https://api.github.com/repos/"+d.REPO+"/issues/123",
                 "body":f"/shadowops staging {m.ACTION} {m.PROJECT} {INFRA} {SOURCE}"}
        repo={"id":m.review(m.PROJECT)["source_repository_id"],"full_name":"evilsysadmin/"+m.PROJECT,
              "default_branch":"main","private":False}
        return env,issue,comment,repo
    def test_exact_owner_and_repo_current_source(self):
        env,issue,comment,repo=self.fixture()
        call=Mock(side_effect=[issue,comment,{"object":{"sha":INFRA}},repo,{"object":{"sha":SOURCE}}])
        self.assertEqual(m.admitted(env,now=NOW,call=call),("456",INFRA,SOURCE))
        for invalid in ({**comment,"body":comment["body"]+" admin"},{**comment,"updated_at":"edited"}):
            with self.assertRaises(m.MongoBlocked):
                m.admitted(env,now=NOW,call=Mock(side_effect=[issue,invalid]))
        with self.assertRaises(m.MongoBlocked):
            m.admitted(env,now=NOW,call=Mock(side_effect=[issue,comment,{"object":{"sha":INFRA}},
                {**repo,"id":999},{"object":{"sha":SOURCE}}]))
        with self.assertRaises(m.MongoBlocked):
            m.admitted(env,now=NOW,call=Mock(side_effect=[issue,comment,{"object":{"sha":INFRA}},
                repo,{"object":{"sha":"c"*40}}]))
    def test_backup_owner_admission_cannot_reuse_runtime_comment(self):
        env,issue,comment,repo=self.fixture()
        backup_env={**env,"CONFIRM":m.BACKUP_CONFIRM}
        backup_comment={**comment,"body":f"/shadowops staging {m.BACKUP_ACTION} {m.PROJECT} {INFRA} {SOURCE}"}
        def call(row):
            return Mock(side_effect=[issue,row,{"object":{"sha":INFRA}},repo,{"object":{"sha":SOURCE}}])
        self.assertEqual(m.admitted(backup_env,now=NOW,call=call(backup_comment),backup=True),("456",INFRA,SOURCE))
        for mode,context,row in ((True,backup_env,comment),(False,env,backup_comment),(False,backup_env,backup_comment)):
            with self.assertRaises(m.MongoBlocked):m.admitted(context,now=NOW,call=call(row),backup=mode)

    def test_backup_inspection_distinct_owner_command_and_read_only_lineage(self):
        env,issue,comment,repo=self.fixture()
        env.update(PROJECT="tactical-shadowops",CONFIRM=m.BACKUP_INSPECT_CONFIRM)
        repo["full_name"]="evilsysadmin/tactical-shadowops"
        comment["body"]=f"/shadowops staging backend-backup-inspect tactical-shadowops {INFRA} {SOURCE}"
        current="c"*40
        def call(row):
            return Mock(side_effect=[issue,row,{"object":{"sha":INFRA}},repo,
                                     {"object":{"sha":current}},{"object":{"sha":current}}])
        with patch.object(m,"PROJECT","tactical-shadowops"),patch.object(m,"review",return_value={"source_repository_id":repo["id"]}),patch.object(m.plan.lineage,"classify",return_value="backend-compatible-ancestor") as proof:
            self.assertEqual(m.admitted(env,now=NOW,call=call(comment),backup=True,inspection=True),("456",INFRA,SOURCE))
            proof.assert_called_once()
            with self.assertRaises(m.MongoBlocked):m.admitted(env,now=NOW,call=call(comment),backup=True)
            with self.assertRaises(m.MongoBlocked):
                m.admitted(env,now=NOW,call=call({**comment,"body":comment["body"].replace("inspect","prepare")}),backup=True,inspection=True)
            proof.return_value="backend-inputs-changed"
            with self.assertRaises(m.MongoBlocked):m.admitted(env,now=NOW,call=call(comment),backup=True,inspection=True)

    def test_only_tactical_backup_create_admits_compatible_frontend_advances(self):
        env,issue,comment,repo=self.fixture()
        env.update(PROJECT="tactical-shadowops",CONFIRM=m.BACKUP_CONFIRM)
        repo["full_name"]="evilsysadmin/tactical-shadowops"
        comment["body"]=f"/shadowops staging backend-backup-prepare tactical-shadowops {INFRA} {SOURCE}"
        def call(heads,row=comment):
            return Mock(side_effect=[issue,row,{"object":{"sha":INFRA}},repo]+[{"object":{"sha":h}} for h in heads])
        with patch.object(m,"PROJECT","tactical-shadowops"),patch.object(m,"review",return_value={"source_repository_id":repo["id"]}),patch.object(m,"backup_source_equivalent",return_value=True) as proof:
            self.assertEqual(m.admitted(env,now=NOW,call=call(["c"*40,"d"*40,"d"*40]),backup=True),("456",INFRA,SOURCE))
            self.assertEqual([x.args[1] for x in proof.call_args_list],["c"*40,"d"*40])
            with self.assertRaises(m.MongoBlocked):m.admitted(env,now=NOW,call=call(["c"*40,"d"*40,"e"*40,"f"*40]),backup=True)
            proof.return_value=False
            with self.assertRaises(m.MongoBlocked):m.admitted(env,now=NOW,call=call(["c"*40]),backup=True)
            proof.reset_mock()
            legacy={**env,"CONFIRM":m.CONFIRM}
            legacy_comment={**comment,"body":comment["body"].replace("backend-backup-prepare","backend-mongo-prepare")}
            with self.assertRaises(m.MongoBlocked):m.admitted(legacy,now=NOW,call=call(["c"*40],legacy_comment))
            proof.assert_not_called()
        env,issue,comment,repo=self.fixture()
        env["CONFIRM"]=m.BACKUP_CONFIRM
        comment["body"]=f"/shadowops staging backend-backup-prepare {m.PROJECT} {INFRA} {SOURCE}"
        with patch.object(m,"backup_source_equivalent",return_value=True) as proof:
            with self.assertRaises(m.MongoBlocked):
                m.admitted(env,now=NOW,call=Mock(side_effect=[issue,comment,{"object":{"sha":INFRA}},repo,{"object":{"sha":"c"*40}}]),backup=True)
            proof.assert_not_called()

    def test_hosted_backup_source_proof_uses_fixed_authenticated_routes(self):
        import base64,hashlib
        from a1_registered_release_adapter import TACTICAL_INPUTS, TACTICAL_BUILD_RECIPE
        import a1_registered_release_adapter as adapter
        head="c"*40
        repo="repos/evilsysadmin/tactical-shadowops"
        recipes={name:name.encode() for name in TACTICAL_BUILD_RECIPE}
        hashes={name:frozenset({hashlib.sha256(raw).hexdigest()}) for name,raw in recipes.items()}
        paths=sorted(TACTICAL_INPUTS)
        tree=[{"path":name,"mode":"040000" if name=="server" else "100644",
               "type":"tree" if name=="server" else "blob","sha":f"{i+1:040x}"} for i,name in enumerate(paths)]
        compare={"status":"ahead","behind_by":0,"ahead_by":4,"total_commits":4,
                 "base_commit":{"sha":SOURCE},"merge_base_commit":{"sha":SOURCE}}
        def route(**kwargs):
            changed=copy.deepcopy(tree)
            if kwargs.get("modified"):
                next(row for row in changed if row["path"]=="server")["sha"]="e"*40
            if kwargs.get("attributes"):
                changed.append({"path":".gitattributes","mode":"100644","type":"blob","sha":"e"*40})
            cases={repo+"/compare/"+SOURCE+"..."+head+"?per_page=1":
                   {**compare,"ahead_by":101,"total_commits":101} if kwargs.get("too_old") else
                   {**compare,"merge_base_commit":{"sha":"e"*40}} if kwargs.get("nonancestor") else compare,
                   repo+"/git/trees/"+SOURCE+"?recursive=1":{"tree":tree,"truncated":False},
                   repo+"/git/trees/"+head+"?recursive=1":{"tree":changed,"truncated":bool(kwargs.get("truncated"))}}
            for name,raw in recipes.items():
                actual=b"changed" if kwargs.get("recipe") else raw
                cases[repo+"/contents/"+name+"?ref="+SOURCE]={"type":"file","path":name,"encoding":"base64",
                    "content":base64.b64encode(actual).decode(),"size":len(actual)}
            return Mock(side_effect=lambda path:cases[path])
        with patch.object(m,"PROJECT","tactical-shadowops"),patch.object(adapter,"TACTICAL_BUILD_RECIPE",hashes):
            good=route()
            self.assertTrue(m.backup_source_equivalent(SOURCE,head,good))
            self.assertEqual(good.call_count,5)
            self.assertTrue(m.backup_source_equivalent(SOURCE,head,good))
            self.assertEqual(good.call_count,5)  # immutable proof cache, not a main-ref cache
            for key in ("modified","attributes","too_old","nonancestor","truncated","recipe"):
                with self.subTest(key=key):
                    self.assertFalse(m.backup_source_equivalent(SOURCE,head,route(**{key:True})))
        m.backup_source_equivalent.cache_clear()

    def test_vault_name_and_tag_isolation(self):
        self.assertEqual(m.GameMongoVault.name,"shadowops-tactics-staging-mongo-candidate")
        self.assertNotEqual(m.GameMongoVault.name,m.CandidateVault.name)
        self.assertEqual(m.GameMongoVault.tags["environment"],"staging")
        self.assertEqual(m.GameMongoVault.tags["purpose"],"mongo-candidate")

if __name__=="__main__":unittest.main()
