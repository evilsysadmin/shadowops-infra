"""Offline create-only two-lane provider and host custody boundary."""
import base64
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_registered_backup_bundle as b
import a1_registered_backup_provision as p
import a1_registered_backup_host as host
import a1_component_package as pkg
from test_project_registered_backend_mongo import Atlas, Store, PROJECT_ID, HOST, CLUSTER, PREFIX, OLD, URIS


class ReaderAtlas(Atlas):
    def request(self,method,path,body=None,allow_missing=False):
        if method=="GET":return super().request(method,path,body,allow_missing)
        assert method=="POST" and path==PREFIX+"/databaseUsers"
        self.calls.append((method,path))
        bundle=self.store.bundle
        assert body["roles"]==[{"databaseName":bundle["database"],"roleName":"read"}]
        assert body["scopes"]==[{"name":CLUSTER,"type":"CLUSTER"}]
        assert body["username"]==bundle["credential"]["username"] and body["username"] not in self.users
        assert body["password"]==bundle["credential"]["password"]
        self.users[body["username"]]={k:copy.deepcopy(v) for k,v in body.items() if k!="password"}
        if self.ambiguous:raise RuntimeError("ambiguous response")
        return {}


class TestBackupPrincipal(unittest.TestCase):
    def fixture(self,project):
        database,_=b.scope(project,ROOT)
        store=Store()
        store.name=b.secret_name(project,ROOT)
        atlas=ReaderAtlas(store)
        runtime="mongodb+srv://runtime-user:fixture-password@"+HOST+"/"+database+"?tls=true&authSource=admin"
        return store,atlas,runtime
    def ensure(self,project,store,atlas,runtime,**kwargs):
        return p.ensure(project,ROOT,atlas,PROJECT_ID,URIS,store,
                        fence=kwargs.get("fence",lambda:None),runtime_reader=kwargs.get("runtime_reader",lambda:runtime),
                        pause=lambda _:None)
    def test_both_lanes_create_once_and_never_changing_runtime(self):
        keys=[]
        for project in b.TARGETS:
            with self.subTest(project=project):
                store,atlas,runtime=self.fixture(project)
                before=copy.deepcopy(atlas.users)
                result=self.ensure(project,store,atlas,runtime)
                self.assertEqual(result["writes"],2)
                self.assertFalse(result["effective_privileges_verified"])
                self.assertFalse(result["backup_verified"])
                self.assertFalse(result["deployment_authorized"])
                self.assertEqual({name:atlas.users[name] for name in OLD},before)
                self.assertEqual(self.ensure(project,store,atlas,runtime)["writes"],0)
                self.assertEqual(store.writes,1)
                self.assertEqual(sum(m=="POST" for m,_ in atlas.calls),1)
                for value in (store.bundle["credential"]["username"],store.bundle["credential"]["password"],
                              store.bundle["encryption_key"],PROJECT_ID,HOST):
                    self.assertNotIn(value,str(result))
                uri,key=b.bind_runtime(project,ROOT,store.bundle,runtime)
                self.assertIn("retryWrites=false",uri)
                self.assertEqual(len(key),32)
                keys.append(key)
                self.assertEqual(p.vault_type(project,ROOT).name,store.name)
        self.assertNotEqual(*keys)
    def test_recover_ambiguous_vault_and_atlas_create_without_replay(self):
        project="tactical-shadowops";store,atlas,runtime=self.fixture(project)
        store.ambiguous=True
        with self.assertRaises(RuntimeError):self.ensure(project,store,atlas,runtime)
        self.assertEqual(len(atlas.users),3)
        store.ambiguous=False;atlas.ambiguous=True
        with self.assertRaises(RuntimeError):self.ensure(project,store,atlas,runtime)
        self.assertEqual(len(atlas.users),4)
        atlas.ambiguous=False
        self.assertEqual(self.ensure(project,store,atlas,runtime)["writes"],0)
        self.assertEqual(sum(m=="POST" for m,_ in atlas.calls),1)
        self.assertEqual(store.writes,1)
    def test_read_only_inspection_absent_partial_and_present(self):
        project="tactical-shadowops";store,atlas,runtime=self.fixture(project)
        def observe():
            start=len(atlas.calls);writes=store.writes
            result=p.observe(project,ROOT,atlas,PROJECT_ID,URIS,store,
                             fence=lambda:None,runtime_reader=lambda:runtime)
            self.assertEqual(store.writes,writes)
            self.assertTrue(all(method=="GET" for method,_ in atlas.calls[start:]))
            self.assertEqual(result["writes"],0)
            self.assertFalse(result["deployment_authorized"])
            self.assertFalse(result["backup_verified"])
            return result
        absent=observe()
        self.assertEqual((absent["vault_custody"],absent["principal"]),("absent","not-observed"))
        store.ambiguous=True
        with self.assertRaises(RuntimeError):self.ensure(project,store,atlas,runtime)
        store.ambiguous=False
        partial=observe()
        self.assertEqual((partial["vault_custody"],partial["principal"]),("metadata-exact","absent"))
        self.ensure(project,store,atlas,runtime)
        present=observe()
        self.assertEqual((present["vault_custody"],present["principal"]),("metadata-exact","read-metadata-exact"))
        for value in (store.bundle["credential"]["username"],store.bundle["credential"]["password"],
                      store.bundle["encryption_key"],PROJECT_ID,HOST):
            self.assertNotIn(value,str(present))
        user=store.bundle["credential"]["username"]
        atlas.users[user]["roles"][0]["roleName"]="readWrite"
        before=(store.writes,sum(m=="POST" for m,_ in atlas.calls))
        with self.assertRaises(p.mongo.PhaseBlocked):observe()
        self.assertEqual(before,(store.writes,sum(m=="POST" for m,_ in atlas.calls)))
    def test_read_only_inspection_detects_custody_drift(self):
        project="tactical-shadowops";store,atlas,runtime=self.fixture(project)
        self.ensure(project,store,atlas,runtime)
        initial=copy.deepcopy(store.bundle)
        changed={**initial,"encryption_key":base64.b64encode(b"x"*32).decode()}
        with patch.object(store,"load",side_effect=[initial,changed]):
            with self.assertRaises(p.mongo.PhaseBlocked):
                p.observe(project,ROOT,atlas,PROJECT_ID,URIS,store,fence=lambda:None,runtime_reader=lambda:runtime)
        self.assertEqual(store.writes,1)
        self.assertEqual(sum(m=="POST" for m,_ in atlas.calls),1)
    def test_wrong_role_runtime_or_key_drift_blocks(self):
        project="tactics-of-matthias";store,atlas,runtime=self.fixture(project)
        with self.assertRaises(pkg.Blocked):
            self.ensure(project,store,atlas,runtime.replace(HOST,"different.mongodb.net"))
        self.assertIsNone(store.bundle)
        self.ensure(project,store,atlas,runtime)
        user=store.bundle["credential"]["username"]
        atlas.users[user]["roles"][0]["roleName"]="readWrite"
        with self.assertRaises(pkg.Blocked):self.ensure(project,store,atlas,runtime)
        atlas.users[user]["roles"][0]["roleName"]="read"
        for field,value in (("encryption_key","short"),("database","admin"),("project","tactical-shadowops")):
            before=store.bundle[field];store.bundle[field]=value
            with self.assertRaises(pkg.Blocked):self.ensure(project,store,atlas,runtime)
            store.bundle[field]=before
        with self.assertRaises(pkg.Blocked):
            self.ensure(project,store,atlas,runtime.replace("runtime-user",user))
        self.assertEqual(sum(m=="POST" for m,_ in atlas.calls),1)
    def test_exact_fence_and_store_name_before_mutation(self):
        project="tactics-of-matthias";store,atlas,runtime=self.fixture(project)
        name=store.name;store.name="shadowops-tactics-staging-runtime-env"
        with self.assertRaises(pkg.Blocked):self.ensure(project,store,atlas,runtime)
        self.assertEqual(atlas.calls,[])
        store.name=name
        with self.assertRaises(ValueError):
            self.ensure(project,store,atlas,runtime,fence=Mock(side_effect=[None,ValueError("drift")]))
        self.assertIsNone(store.bundle)
    def test_workflow_binds_existing_runtime_candidate_before_any_create(self):
        project=p.mongo.PROJECT
        store,atlas,runtime=self.fixture(project)
        runtime_store=Mock(vault="fixture-vault",compartment="fixture-compartment")
        store.vault=runtime_store.vault;store.compartment=runtime_store.compartment
        env={key:"fixture" for key in ("IDENTITY_ATLAS_PROJECT_ID","ATLAS_API_PUBLIC_KEY","ATLAS_API_PRIVATE_KEY",
             *p.mongo.URI_KEYS,"OCI_TENANCY_OCID","OCI_USER_OCID","OCI_FINGERPRINT","OCI_PRIVATE_KEY")}
        env.update(PROJECT=project,CONFIRM=p.mongo.BACKUP_CONFIRM,IDENTITY_ATLAS_PROJECT_ID=PROJECT_ID)
        env.update(dict(zip(p.mongo.URI_KEYS,URIS)))
        admit=Mock(return_value=("456","a"*40,"b"*40))
        image=Mock(return_value={"status":"image-attested","digest":"sha256:"+"c"*64})
        existing={"credential":{"username":"runtime-user","password":"fixture-password"},
                  "host":HOST,"database":b.scope(project,ROOT)[0]}
        reader=Mock(return_value=None)
        kwargs=dict(admit=admit,image=image,factory=lambda *a:atlas,
                    runtime_vault=lambda *a:runtime_store,backup_vault=lambda *a:lambda *a:store,
                    runtime_candidate=reader,root=ROOT)
        with patch("oci_control_plane.config_from_env",return_value={}):
            with self.assertRaises(pkg.Blocked):p.operate(env,Mock(),**kwargs)
            self.assertEqual(store.writes,0)
            self.assertEqual(sum(m=="POST" for m,_ in atlas.calls),0)
            reader.return_value=existing
            result=p.operate(env,Mock(),**kwargs)
        self.assertEqual(result["writes"],2)
        self.assertEqual(result["request_id"],"456")
        self.assertTrue(all(call.kwargs=={"backup":True} for call in admit.call_args_list))
        self.assertTrue(all(call.args[3] is runtime_store for call in reader.call_args_list))

    def test_inspection_workflow_never_calls_prepare(self):
        project="tactical-shadowops";store,atlas,runtime=self.fixture(project)
        runtime_store=Mock(vault="fixture-vault",compartment="fixture-compartment")
        store.vault=runtime_store.vault;store.compartment=runtime_store.compartment
        env={key:"fixture" for key in ("IDENTITY_ATLAS_PROJECT_ID","ATLAS_API_PUBLIC_KEY","ATLAS_API_PRIVATE_KEY",
             *p.mongo.URI_KEYS,"OCI_TENANCY_OCID","OCI_USER_OCID","OCI_FINGERPRINT","OCI_PRIVATE_KEY")}
        env.update(PROJECT=project,CONFIRM=p.mongo.BACKUP_INSPECT_CONFIRM,IDENTITY_ATLAS_PROJECT_ID=PROJECT_ID)
        env.update(dict(zip(p.mongo.URI_KEYS,URIS)))
        admit=Mock(return_value=("456","a"*40,"b"*40))
        image=Mock(return_value={"status":"image-attested","digest":"sha256:"+"c"*64})
        existing={"credential":{"username":"runtime-user","password":"fixture-password"},
                  "host":HOST,"database":b.scope(project,ROOT)[0]}
        with patch.object(p.mongo,"PROJECT",project),patch("oci_control_plane.config_from_env",return_value={}),patch.object(p,"ensure",side_effect=AssertionError("write entry")):
            result=p.operate(env,Mock(),admit=admit,image=image,factory=lambda *a:atlas,
                             runtime_vault=lambda *a:runtime_store,backup_vault=lambda *a:lambda *a:store,
                             runtime_candidate=Mock(return_value=existing),root=ROOT)
        self.assertEqual(result["writes"],0)
        self.assertEqual(result["principal"],"not-observed")
        self.assertTrue(all(call.kwargs=={"backup":True,"inspection":True} for call in admit.call_args_list))
        self.assertEqual(store.writes,0)
        self.assertTrue(all(m=="GET" for m,_ in atlas.calls))

    def test_public_receipt_projects_only_validated_metadata(self):
        env={"CONFIRM":p.mongo.BACKUP_INSPECT_CONFIRM,"PROJECT":"tactical-shadowops",
             "REQUEST_ID":"456","INFRA_SHA":"a"*40,"SOURCE_SHA":"b"*40}
        result={"project":"tactical-shadowops","environment":"staging","vault_custody":"metadata-exact",
                "principal":"absent","writes":0,"request_id":"456","infra_sha":"a"*40,"source_sha":"b"*40,
                "image_digest":"sha256:"+"c"*64,"existing_assignments_changed":False,
                "effective_privileges_verified":False,"backup_verified":False,"deployment_authorized":False,
                "password":"must-not-be-emitted","nested":{"encryption_key":"private"}}
        receipt=p.public_receipt(result,env)
        self.assertNotIn("must-not-be-emitted",str(receipt))
        self.assertNotIn("nested",receipt)
        self.assertEqual(receipt["principal"],"absent")
        for k,v in (("image_digest","sensitive"),("principal","arbitrary"),("writes",1),("infra_sha","d"*40)):
            with self.assertRaises(pkg.Blocked):p.public_receipt({**result,k:v},env)

    def test_host_reader_exact_name_and_runtime_binding(self):
        project="tactical-shadowops";store,atlas,runtime=self.fixture(project)
        self.ensure(project,store,atlas,runtime)
        vault="ocid1.vault.oc1.eu-frankfurt-1.synthetic0123456789"
        def output(*args,**kwargs):
            self.assertEqual(kwargs["env"]["SHADOWOPS_SECRET_NAME"],store.name)
            self.assertEqual(kwargs["env"]["SHADOWOPS_VAULT_ID"],vault)
            return Mock(returncode=0,stdout=base64.b64encode(json.dumps(store.bundle).encode()).decode())
        current=Mock(return_value={"mongo_uri":runtime})
        uri,key=host.read_private(project,ROOT,locator=lambda:vault,sdk=lambda:None,runner=output,runtime=current)
        self.assertEqual((uri,key),b.bind_runtime(project,ROOT,store.bundle,runtime))
        self.assertEqual(current.call_count,2)
        current.side_effect=[{"mongo_uri":runtime},{"mongo_uri":runtime+"&appName=changed"}]
        with self.assertRaises(pkg.Blocked):
            host.read_private(project,ROOT,locator=lambda:vault,sdk=lambda:None,runner=output,runtime=current)
        with self.assertRaises(pkg.Blocked):
            host.read_private("production",ROOT,locator=lambda:vault,sdk=lambda:None,runner=output,runtime=current)

if __name__=="__main__":unittest.main()
