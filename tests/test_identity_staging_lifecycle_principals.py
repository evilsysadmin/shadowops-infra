"""Offline scoped candidate principal/custody failure and replay tests."""
import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace as NS

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import identity_staging_lifecycle_principals as p

PROJECT="a"*24
HOST="sample.mongodb.net"
TARGET={"project_id":PROJECT,"host":HOST,"cluster":"Cluster0"}
OLD={"runtime-old","inventory-old","backup-old"}
URIS=[f"mongodb+srv://{name}:fixture-test-password-2026@{HOST}/shadowops_identity_staging?tls=true&authSource=admin"
      for name in sorted(OLD)]


class Store:
    def __init__(self):
        self.bundle=None
        self.writes=0
        self.fail=False
    def load(self):return copy.deepcopy(self.bundle)
    def create(self,bundle):
        assert self.bundle is None
        self.writes+=1
        self.bundle=copy.deepcopy(bundle)
        if self.fail:raise RuntimeError("ambiguous create")


class PrincipalTests(unittest.TestCase):
    def setUp(self):
        self.store=Store();self.users={};self.calls=[];self.old_state=["old-scope"]
        self.fence=Mock()
        self.api=Mock(side_effect=self.request)
        self.client=NS(request=self.api)
        self.binding_patch=patch.object(p,"binding",side_effect=lambda *a:(TARGET,OLD,list(self.old_state)))
        self.binding_patch.start();self.addCleanup(self.binding_patch.stop)
        self.fail_post=False

    def request(self,method,path,body=None,allow_missing=False):
        self.calls.append((method,path))
        base="/api/atlas/v2/groups/"+PROJECT+"/databaseUsers"
        if method=="GET":
            assert path.startswith(base+"/admin/")
            return copy.deepcopy(self.users.get(path.rsplit("/",1)[-1]))
        assert method=="POST" and path==base and self.store.bundle
        kind=next(kind for kind,row in self.store.bundle["credentials"].items() if row["username"]==body["username"])
        assert body["password"]==self.store.bundle["credentials"][kind]["password"]
        assert body["roles"]==[{"databaseName":"admin","roleName":p.ROLES[kind]}]
        assert body["scopes"]==[{"name":"Cluster0","type":"CLUSTER"}]
        assert body["username"] not in self.users and body["username"] not in OLD
        self.users[body["username"]]={k:copy.deepcopy(v) for k,v in body.items() if k!="password"}
        if self.fail_post:raise RuntimeError("ambiguous response")
        return copy.deepcopy(self.users[body["username"]])

    def ensure(self):
        return p.ensure(self.client,PROJECT,URIS,self.store,fence=self.fence,pause=lambda _:None)

    def test_create_once_vault_before_users_no_writer_or_restore(self):
        result=self.ensure()
        self.assertEqual(result["created_principal_kinds"],list(p.ROLES))
        self.assertEqual(result["writes"],5)
        self.assertEqual(result["vault_custody"],"created")
        self.assertFalse(result["existing_assignments_changed"])
        self.assertFalse(result["writer_assigned"])
        self.assertFalse(result["restore_assigned"])
        self.assertFalse(result["effective_privileges_verified"])
        self.assertFalse(result["activation_authorized"])
        self.assertEqual(self.store.writes,1)
        self.assertEqual(self.ensure()["writes"],0)
        self.assertEqual(len([c for c in self.calls if c[0]=="POST"]),4)
        self.assertTrue(all(c[0] in ("GET","POST") for c in self.calls))
        self.assertEqual(len(self.users),4)
        for row in self.store.bundle["credentials"].values():
            self.assertNotIn(row["password"],str(result))
            self.assertNotIn(row["username"],str(result))
        self.assertNotIn(self.store.bundle["backup_key"],str(result))
        self.assertEqual(len({x["password"] for x in self.store.bundle["credentials"].values()}),4)
        self.assertIn("tls=true",p.private_uri(self.store.bundle,"backup_v3"))

    def test_ambiguous_vault_and_atlas_create_recover_without_overwrite(self):
        self.store.fail=True
        with self.assertRaises(RuntimeError):self.ensure()
        self.assertEqual(self.users,{})
        self.store.fail=False;self.fail_post=True
        with self.assertRaises(RuntimeError):self.ensure()
        self.assertEqual(len(self.users),1)
        self.fail_post=False
        self.assertEqual(self.ensure()["writes"],3)
        self.assertEqual(len(self.users),4)
        self.assertEqual(self.store.writes,1)

    def test_drifted_scope_or_user_auth_refuse_without_grant_or_reset(self):
        self.ensure()
        name=next(iter(self.users))
        self.users[name]["scopes"]=[]
        with self.assertRaises(p.PrincipalBlocked):self.ensure()
        self.assertEqual(len([c for c in self.calls if c[0]=="POST"]),4)
        self.users[name]["scopes"]=[{"name":"Cluster0","type":"CLUSTER"}]
        self.users[name]["awsIAMType"]="ROLE"
        with self.assertRaises(p.PrincipalBlocked):self.ensure()

    def test_old_users_drift_stops_before_next_create(self):
        def changed(method,path,body=None,allow_missing=False):
            result=self.request(method,path,body,allow_missing)
            if method=="POST":self.old_state.append("changed-scope")
            return result
        self.api.side_effect=changed
        with self.assertRaises(p.PrincipalBlocked):self.ensure()
        self.assertEqual(len(self.users),1)

    def test_malformed_custody_and_preexisting_collision_no_post(self):
        self.store.bundle=p.make_bundle(TARGET,OLD)
        self.store.bundle["host"]="foreign.mongodb.net"
        with self.assertRaises(p.PrincipalBlocked):self.ensure()
        self.assertEqual(self.users,{})
        self.store.bundle=None
        fixture=p.make_bundle(TARGET,OLD)
        name=fixture["credentials"]["runtime"]["username"]
        self.users[name]={"username":name}
        with patch.object(p,"make_bundle",return_value=fixture):
            with self.assertRaises(p.PrincipalBlocked):self.ensure()
        self.assertEqual(self.store.writes,0)

    def test_backup_key_and_role_allowlist_strict(self):
        bundle=p.make_bundle(TARGET,OLD)
        for changes in ({"environment":"production"},{"backup_key":"not-key"},{"nonce":"bad"},
                        {"credentials":{**bundle["credentials"],"writer":{}}}):
            with self.assertRaises(p.PrincipalBlocked):p.validate_bundle({**bundle,**changes},TARGET,OLD)


class BindingTests(unittest.TestCase):
    def test_exact_cluster_binding_and_all_roles_required(self):
        names=p.roleplan.definition_payloads()
        legacy=set(p.manager.ROLE_BY_KIND.values())
        report={"existing_assignments":dict.fromkeys(("runtime","inventory","backup"),"database-scoped"),
                "legacy_roles":{name:"exact" for name in names if name in legacy},
                "versioned_roles":{name:"exact" for name in names if name not in legacy}}
        client=Mock()
        client.request.return_value={"totalCount":1,"results":[{"name":"Cluster0","groupId":PROJECT,
                    "connectionStrings":{"standardSrv":"mongodb+srv://"+HOST}}]}
        with patch.object(p.roleplan,"_read_role_state",return_value=(report,["private"])):
            target,names,old=p.binding(client,PROJECT,URIS)
            self.assertEqual((target,names,old),(TARGET,OLD,["private"]))
            client.request.return_value["totalCount"]=2
            with self.assertRaises(p.PrincipalBlocked):p.binding(client,PROJECT,URIS)
            client.request.return_value["totalCount"]=1
            report["versioned_roles"][next(iter(report["versioned_roles"]))]="missing"
            with self.assertRaises(p.PrincipalBlocked):p.binding(client,PROJECT,URIS)


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.sdk=Mock()
        self.rows=[]
        self.sdk.pagination.list_call_get_all_results.side_effect=lambda *a,**k:NS(data=list(self.rows))
        self.client=self.sdk.vault.VaultsClient.return_value
        self.reader=self.sdk.secrets.SecretsClient.return_value
        self.sdk.vault.models.Base64SecretContentDetails.side_effect=lambda **k:NS(**k)
        self.sdk.vault.models.CreateSecretDetails.side_effect=lambda **k:NS(**k)
        self.create=self.sdk.vault.VaultsClientCompositeOperations.return_value.create_secret_and_wait_for_state
        self.secret_id="ocid1.vaultsecret.oc1.eu-frankfurt-1.fixture"
        def created(details,**kw):
            self.rows.append(NS(id=self.secret_id,secret_name=details.secret_name,vault_id=details.vault_id,
                    compartment_id=details.compartment_id,key_id=details.key_id,
                    lifecycle_state="ACTIVE",freeform_tags=details.freeform_tags))
            self.reader.get_secret_bundle_by_name.return_value=NS(data=NS(
                    secret_id=self.secret_id,secret_bundle_content=NS(content=details.secret_content.content)))
            return NS(data=self.rows[0])
        self.create.side_effect=created
        with patch("oci_control_plane.resolve_existing_host",return_value=("compartment","host")), \
             patch("chronicles_api_provision.resolve_vault",return_value=("vault","key","compartment")):
            self.store=p.CandidateVault(self.sdk,{"region":"eu-frankfurt-1"},"123")
        self.bundle=p.make_bundle(TARGET,OLD)

    def test_fixed_vault_new_private_bundle_no_existing_secret_changes(self):
        self.assertIsNone(self.store.load())
        self.store.create(self.bundle)
        self.assertEqual(self.store.load(),self.bundle)
        with self.assertRaises(p.PrincipalBlocked):self.store.create(self.bundle)
        self.create.assert_called_once();self.client.update_secret.assert_not_called()
        details=self.create.call_args.args[0]
        self.assertEqual(details.secret_name,p.SECRET_NAME)
        self.assertEqual(details.freeform_tags,p.TAGS)

    def test_foreign_vault_metadata_refuses_read(self):
        self.store.create(self.bundle)
        count=self.reader.get_secret_bundle_by_name.call_count
        self.rows[0].freeform_tags={"purpose":"foreign"}
        with self.assertRaises(p.PrincipalBlocked):self.store.load()
        self.assertEqual(self.reader.get_secret_bundle_by_name.call_count,count)


class WorkflowTests(unittest.TestCase):
    def test_distinct_guard_missing_config_no_provider_or_vault(self):
        from identity_staging_lifecycle_role_plan import PRINCIPAL_CONFIRM, CONFIRM
        factory=Mock();vault=Mock()
        admit=Mock(return_value=("123","a"*40))
        with self.assertRaises(p.PrincipalBlocked):
            p.run({"CONFIRM":CONFIRM},Mock(),admit=admit,factory=factory,vault=vault)
        report=p.run({"CONFIRM":PRINCIPAL_CONFIRM},Mock(),admit=admit,factory=factory,vault=vault)
        self.assertEqual(report["status"],"missing-candidate-configuration")
        self.assertEqual(report["writes"],0)
        factory.assert_not_called();vault.assert_not_called()

    def test_distinct_protected_job_and_existing_observe_has_no_oci(self):
        root=Path(__file__).resolve().parents[1]
        text=(root/".github/workflows/identity-staging-lifecycle-role-plan.yml").read_text()
        public_job,private_job=text.split("  candidate-principals:",1)
        self.assertNotIn("OCI_PRIVATE_KEY:",public_job)
        self.assertIn("OCI_PRIVATE_KEY: ${{ secrets.OCI_PRIVATE_KEY }}",private_job)
        self.assertIn("inputs.confirm == 'CREATE_STAGING_LIFECYCLE_CANDIDATE_PRINCIPALS'",private_job)
        self.assertIn("github.actor == 'github-actions[bot]'",private_job)
        self.assertIn("environment: staging",private_job)
        self.assertIn("group: shadowops-identity-atlas-roles",private_job)

if __name__=="__main__":unittest.main()
