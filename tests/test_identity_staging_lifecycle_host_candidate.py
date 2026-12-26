"""Offline v3 candidate configuration and bounded root preparation contracts."""
import copy
import json
import os
import tempfile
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


class BackupReaderRebind(unittest.TestCase):
    def setUp(self):
        credential_bundle=bundle.make_bundle(TARGET,OLD)
        self.service,self.prior=candidate.derive(ACTIVE,credential_bundle,SHA,FINGERPRINT)
        self.desired={**self.prior,"reader_sha":"e"*40,"readers_sha256":"f"*64}
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/"candidate.json"
        self.path.write_text(json.dumps(self.prior))
        self.path.chmod(0o400)
        self.prepare=Mock()
        self.prepare.load_private.side_effect=lambda path,uid:json.loads(path.read_text())
        self.prepare.candidate_is_mounted.return_value=False
        self.verify=Mock()
        self.uid=os.getuid()

    def inspect(self,desired):
        return host.inspect_backup_rebind(self.path,desired,prepare=self.prepare,
                verify_prior=self.verify,uid=self.uid)

    def test_exact_key_and_credentials_preserved_across_reviewed_reader_change(self):
        self.assertEqual(self.inspect(self.desired),(True,self.prior))
        self.verify.assert_called_once_with(self.prior,self.desired)
        host.replace_backup_reader(self.path,self.prior,self.desired,prepare=self.prepare,
                verify_prior=self.verify,uid=self.uid)
        self.assertEqual(json.loads(self.path.read_text()),self.desired)
        self.assertEqual(self.path.stat().st_mode&0o777,0o400)
        self.assertEqual(self.inspect(self.desired),(True,None))
        self.assertEqual(list(self.path.parent.iterdir()),[self.path])

    def test_refuses_any_secret_drift_or_unverified_reader(self):
        for changed in ("password","backup_key","username","host"):
            desired={**self.desired,changed:"different-value-0123456789"}
            with self.assertRaises(ValueError):self.inspect(desired)
        self.verify.side_effect=ValueError("not reviewed")
        with self.assertRaises(ValueError):self.inspect(self.desired)
        self.assertEqual(json.loads(self.path.read_text()),self.prior)
        self.verify.reset_mock(side_effect=True)
        self.prepare.candidate_is_mounted.return_value=True
        with self.assertRaises(ValueError):self.inspect(self.desired)
        self.verify.assert_not_called()

    def test_prior_reader_bytes_must_match_exact_ancestor(self):
        from identity_staging_atlas_backup_v3 import readers_digest
        old={**self.prior,"readers_sha256":readers_digest(
            {label:label.encode() for label in host.BACKUP_READER_LABELS})}
        def git(*args):
            if args[0]=="rev-parse":return (self.desired["reader_sha"]+"\n").encode()
            if args[0]=="merge-base":
                self.assertEqual(args,("merge-base","--is-ancestor",old["reader_sha"],self.desired["reader_sha"]))
                return b""
            if args[0]=="show":return args[1].split(":",1)[1].encode()
            self.fail(args)
        with patch.object(host,"git",side_effect=git):
            host.verify_backup_predecessor(old,self.desired)
            with self.assertRaises(ValueError):host.verify_backup_predecessor(self.prior,self.desired)



class ActiveBackupReaderRebind(unittest.TestCase):
    def setUp(self):
        self.bundle=bundle.make_bundle(TARGET,OLD)
        self.active,self.prior=candidate.derive(ACTIVE,self.bundle,SHA,FINGERPRINT)
        self.active.update(admin_lifecycle_enabled=True,
            admin_lifecycle_mongo_uri="mongodb+srv://writer-fixed:fixture-pass-2026@sample.mongodb.net/shadowops_identity_staging?tls=true&authSource=admin")
        self.desired={**self.prior,"reader_sha":"e"*40,"readers_sha256":"f"*64}
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/"backup.json"
        self.path.write_text(json.dumps(self.prior));self.path.chmod(0o400)
        self.prepare=Mock()
        self.prepare.load_private.side_effect=lambda path,uid:json.loads(path.read_text())
        self.prepare.candidate_is_mounted.return_value=False
        self.observe=Mock(return_value=copy.deepcopy(RELEASE))
        self.load_active=Mock(return_value=copy.deepcopy(self.active))
        self.vault=Mock(return_value=copy.deepcopy(self.bundle))
        self.preflight=Mock();self.network=Mock();self.schema=Mock();self.shared=Mock()
        self.scope=Mock(return_value=True);self.timer=Mock(return_value=True);self.reader=Mock(return_value=True)
        # Exercise the actual existing backup CAS with a synthetic historical
        # fingerprint proof, not with any system credential or mount.
        original_inspect=host.inspect_backup_rebind
        original_replace=host.replace_backup_reader
        self.prior_proof=Mock()
        self.enterContext(patch.object(host,"inspect_backup_rebind",side_effect=lambda path,desired,**kwargs:
            original_inspect(path,desired,**{**kwargs,"verify_prior":self.prior_proof,"uid":os.getuid()})))
        self.enterContext(patch.object(host,"replace_backup_reader",side_effect=lambda path,previous,desired,**kwargs:
            original_replace(path,previous,desired,verify_prior=self.prior_proof,uid=os.getuid(),**kwargs)))
        self.enterContext(patch.object(host,"validate_existing",side_effect=lambda path,desired,uid,**kwargs:
            path==self.path and json.loads(path.read_text())==desired))

    def execute(self):
        return host.prepare_locked("e"*40,"f"*64,observe=self.observe,load_active=self.load_active,
            read_bundle=self.vault,prepare=self.prepare,preflight=self.preflight,admit_image=Mock(return_value=True),
            shared=self.shared,network_command=self.network,schema=self.schema,backup_path=self.path,
            lifecycle_exposed=self.scope,timer_ready=self.timer,reader_ready=self.reader)

    def assert_no_service_write(self):
        self.prepare._write_new.assert_not_called();self.preflight.assert_not_called()
        self.network.assert_not_called();self.schema.assert_not_called()

    def test_active_reader_metadata_only_and_repeated_prepare_is_noop(self):
        self.assertEqual(candidate.derive_active_backup(self.active,self.bundle,"e"*40,"f"*64),self.desired)
        result=self.execute()
        self.assertIn("IDENTITY_LIFECYCLE_ACTIVE_BACKUP_READER status=rebound",result)
        self.assertEqual(json.loads(self.path.read_text()),self.desired)
        self.assertNotIn(self.bundle["backup_key"],result)
        before=self.path.stat().st_ino
        self.assertIn("status=current",self.execute());self.assertEqual(self.path.stat().st_ino,before)
        self.assert_no_service_write()

    def test_missing_backup_scope_or_timer_denies_without_writes(self):
        self.scope.return_value=False
        with self.assertRaises(ValueError):self.execute()
        self.scope.return_value=True;self.timer.return_value=False
        with self.assertRaises(ValueError):self.execute()
        self.timer.return_value=True;self.reader.return_value=False
        with self.assertRaises(ValueError):self.execute()
        self.reader.return_value=True;self.path.unlink()
        with self.assertRaises(ValueError):self.execute()
        self.assertFalse(self.path.exists());self.assert_no_service_write()

    def test_reject_foreign_bundle_or_active_connection(self):
        self.vault.return_value=bundle.make_bundle(TARGET,OLD)
        with self.assertRaises(ValueError):self.execute()
        self.vault.return_value=self.bundle
        self.load_active.return_value={**self.active,"admin_lifecycle_mongo_uri":self.active["admin_lifecycle_mongo_uri"].replace("sample.mongodb.net","foreign.mongodb.net")}
        with self.assertRaises(ValueError):self.execute()
        self.assertEqual(json.loads(self.path.read_text()),self.prior);self.assert_no_service_write()

    def test_changed_observation_or_backup_secret_refuses_before_write(self):
        self.observe.side_effect=[RELEASE,{**RELEASE,"source_sha":"f"*40}]
        with self.assertRaises(ValueError):self.execute()
        self.observe.side_effect=None;self.observe.return_value=RELEASE
        prior={**self.prior,"password":"changed-private-fixture-0123456789"}
        self.path.chmod(0o600);self.path.write_text(json.dumps(prior));self.path.chmod(0o400)
        with self.assertRaises(ValueError):self.execute()
        self.assertEqual(json.loads(self.path.read_text()),prior);self.assert_no_service_write()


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
        self.exists=Mock(side_effect=[False,True,True])
        self.patch=patch.object(host,"validate_existing",self.exists)
        self.patch.start();self.addCleanup(self.patch.stop)
        self.rebind_probe=patch.object(host,"inspect_backup_rebind",return_value=(False,None))
        self.rebind_probe.start();self.addCleanup(self.rebind_probe.stop)

    def execute(self):
        return host.prepare_locked(SHA,FINGERPRINT,observe=self.observe,load_active=self.active,
            read_bundle=self.vault,prepare=self.prepare,preflight=self.preflight,admit_image=self.admit,
            shared=self.shared,network_command=self.network,schema=self.schema,nonce="f"*24,
            lifecycle_exposed=lambda:False,timer_ready=lambda:False,reader_ready=lambda:True)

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
