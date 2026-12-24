"""Offline v3 candidate configuration and bounded root preparation contracts."""
import copy
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace as NS

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import identity_staging_lifecycle_candidate_bundle as bundle
import identity_staging_lifecycle_host_candidate as candidate

spec=importlib.util.spec_from_file_location("candidate_host",ROOT/"host/identity-atlas-staging-lifecycle-prepare.py")
host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
TARGET={"project_id":"a"*24,"host":"sample.mongodb.net","cluster":"Cluster0"}
OLD={"runtime-old","inventory-old"}
ACTIVE={"environment":"staging","mongo_uri":"mongodb+srv://runtime-old:fixture-pass-2026@sample.mongodb.net/shadowops_identity_staging?tls=true&authSource=admin",
        "admin_inventory_mongo_uri":"mongodb+srv://inventory-old:fixture-pass-2026@sample.mongodb.net/shadowops_identity_staging?tls=true&authSource=admin",
        "mongo_ca_pem":"","mongo_privilege_mode":"database-scoped","admin_inventory_access_history":True,
        "registered_origins":{"tactics":"https://staging.tactics.shadowops.dpdns.org"},
        "consumers":{"chronicles":"synthetic-proof","tactics":"synthetic-proof-2"},"signing_seed":"synthetic","registration_invite_sha256":"synthetic",
        "admin_lifecycle_enabled":False}
SHA="a"*40
FINGERPRINT="b"*64
RELEASE={"config":"/etc/shadowops/identity-staging/atlas-registered-blackprotocol-service.json","source_sha":"c"*40,
         "digest":"sha256:"+"d"*64}


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.bundle=bundle.make_bundle(TARGET,OLD)

    def test_derivation_preserves_all_non_database_config_and_disables_writer(self):
        original=copy.deepcopy(ACTIVE)
        service,backup=candidate.derive(ACTIVE,self.bundle,SHA,FINGERPRINT)
        self.assertEqual(ACTIVE,original)
        changed=set(k for k in set(ACTIVE)|set(service) if ACTIVE.get(k)!=service.get(k))
        self.assertEqual(changed,{"mongo_uri","admin_inventory_mongo_uri","mongo_privilege_mode"})
        self.assertEqual(service["mongo_uri"],bundle.private_uri(self.bundle,"runtime"))
        self.assertEqual(service["admin_inventory_mongo_uri"],bundle.private_uri(self.bundle,"inventory"))
        self.assertFalse(service["admin_lifecycle_enabled"])
        self.assertNotIn("admin_lifecycle_mongo_uri",service)
        self.assertEqual(backup["snapshot_schema"],3)
        self.assertEqual(backup["reader_sha"],SHA)
        self.assertEqual(backup["readers_sha256"],FINGERPRINT)
        self.assertEqual(backup["password"],self.bundle["credentials"]["backup_v3"]["password"])
        self.assertEqual(backup["backup_key"],self.bundle["backup_key"])
        self.assertNotIn(self.bundle["credentials"]["schema"]["password"],str(service)+str(backup))

    def test_wrong_host_env_lifecycle_or_reader_refused(self):
        for changed in ({"environment":"production"},{"mongo_privilege_mode":"unknown"},
                        {"admin_lifecycle_enabled":True},{"admin_inventory_mongo_uri":ACTIVE["admin_inventory_mongo_uri"].replace("sample.mongodb.net","foreign.mongodb.net")}):
            with self.assertRaises(ValueError):candidate.derive({**ACTIVE,**changed},self.bundle,SHA,FINGERPRINT)
        with self.assertRaises(ValueError):candidate.derive(ACTIVE,self.bundle,"main",FINGERPRINT)

    def test_schema_transport_no_password_in_arguments_and_exact_marker(self):
        runner=Mock(return_value=NS(returncode=0,stdout=candidate.MARKER+"\n"))
        net="shadowops-identity-atlas-backup-"+"a"*24
        self.assertEqual(candidate.verify_schema(self.bundle,net,runner=runner),candidate.MARKER)
        args=runner.call_args.args[0]
        self.assertIn("--read-only",args)
        self.assertIn("mongosh",args)
        self.assertIn("/dev/stdin",args)
        password=self.bundle["credentials"]["schema"]["password"]
        self.assertNotIn(password,str(args))
        self.assertNotIn(password,str(runner.call_args.kwargs["env"]))
        script=runner.call_args.kwargs["input"]
        self.assertIn(password,script)
        self.assertIn("authenticatedUserPrivileges",script)
        self.assertIn("expireAfterSeconds",script)
        self.assertIn("staging_native_stepup_nonce_unique",script)
        self.assertNotIn("dropIndex",script)
        self.assertNotIn("deleteMany",script)
        runner.return_value=NS(returncode=0,stdout="private output")
        with self.assertRaises(ValueError):candidate.verify_schema(self.bundle,net,runner=runner)
        with self.assertRaises(ValueError):candidate.verify_schema(self.bundle,"host",runner=runner)


class RootTransaction(unittest.TestCase):
    def setUp(self):
        self.bundle=bundle.make_bundle(TARGET,OLD)
        self.observe=Mock(return_value=copy.deepcopy(RELEASE))
        self.active=Mock(return_value=copy.deepcopy(ACTIVE))
        self.vault=Mock(return_value=self.bundle)
        self.shared=Mock()
        self.prepare=Mock()
        self.schema=Mock(return_value=candidate.MARKER)
        self.admit=Mock(return_value=True)
        self.preflight=Mock(return_value="IDENTITY_ATLAS_PREFLIGHT_OK source_sha="+RELEASE["source_sha"]+" digest="+RELEASE["digest"])
        self.network=Mock()
        self.exists=Mock(side_effect=[False,False,True,True])
        self.patch=patch.object(host,"validate_existing",self.exists)
        self.patch.start();self.addCleanup(self.patch.stop)

    def execute(self):
        return host.prepare_locked(SHA,FINGERPRINT,observe=self.observe,load_active=self.active,
            read_bundle=self.vault,prepare=self.prepare,preflight=self.preflight,admit_image=self.admit,
            shared=self.shared,network_command=self.network,schema=self.schema,nonce="f"*24)

    def test_create_distinct_files_then_actual_preflight_then_bounded_schema(self):
        result=self.execute()
        self.assertIn("IDENTITY_LIFECYCLE_CANDIDATE_PREPARED",result)
        self.assertEqual(self.prepare._write_new.call_count,2)
        paths=[call.args[0] for call in self.prepare._write_new.call_args_list]
        self.assertEqual(paths,[host.SERVICE,host.BACKUP])
        self.preflight.assert_called_once_with(RELEASE,host.SERVICE)
        self.schema.assert_called_once_with(self.bundle,"shadowops-identity-atlas-backup-"+"f"*24)
        self.assertEqual([x.args[0][2] for x in self.network.call_args_list],["create","rm"])
        self.assertNotIn(self.bundle["backup_key"],result)

    def test_candidate_preflight_or_predecessor_drift_blocks_schema(self):
        self.preflight.return_value="bad"
        with self.assertRaises(ValueError):self.execute()
        self.schema.assert_not_called();self.network.assert_not_called()

    def test_schema_failure_removes_only_temporary_network(self):
        self.schema.side_effect=RuntimeError("private")
        with self.assertRaises(RuntimeError):self.execute()
        self.assertEqual([x.args[0][2] for x in self.network.call_args_list],["create","rm"])
        self.assertEqual(self.network.call_args_list[-1].args[0][-1],"shadowops-identity-atlas-backup-"+"f"*24)


if __name__=="__main__":unittest.main()
