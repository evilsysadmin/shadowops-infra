"""Pure two-phase lifecycle configuration and exact rollback contract."""
import copy
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch,Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import identity_staging_lifecycle_activation as a
import identity_staging_lifecycle_candidate_bundle as b
import identity_staging_lifecycle_writer_bundle as w
from identity_staging_lifecycle_host_candidate import derive
from test_identity_staging_lifecycle_host_candidate import ACTIVE,TARGET,OLD,SHA,FINGERPRINT,RELEASE
from test_cyberradar_identity_custody import key
from identity_staging_atlas_transition import AtlasTransitionBlocked

ACTIVE=copy.deepcopy(ACTIVE)
ACTIVE["registered_origins"]={"blackprotocol":"https://staging.blackprotocol.shadowops.dpdns.org"}
ACTIVE["consumers"]={"chronicles":"soc1_"+key(1),"blackprotocol":"soc1_"+key(2)}


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.candidate=b.make_bundle(TARGET,OLD)
        self.writer=w.make_writer(TARGET,self.candidate,OLD)
        self.scoped_candidate,self.backup=derive(ACTIVE,self.candidate,SHA,FINGERPRINT)
    def configs(self,*args):
        return a.derive_configs(*args)
    def test_exact_writer_custody_and_two_distinct_config_phases(self):
        scoped,enabled=self.configs(ACTIVE,self.scoped_candidate,self.backup,self.candidate,self.writer,SHA,FINGERPRINT)
        self.assertFalse(scoped["admin_lifecycle_enabled"])
        self.assertTrue(enabled["admin_lifecycle_enabled"])
        self.assertEqual(enabled,{**scoped,"admin_lifecycle_enabled":True})
        self.assertEqual(scoped["admin_lifecycle_mongo_uri"],w.private_writer_uri(self.writer))
        self.assertEqual(scoped["registered_origins"],ACTIVE["registered_origins"])
        self.assertEqual(scoped["consumers"],ACTIVE["consumers"])
        self.assertNotIn("mongo_privilege_mode",scoped)
        self.assertEqual(scoped["signing_seed"],ACTIVE["signing_seed"])
    def test_stale_candidate_or_tampered_writer_refused(self):
        for changed in ({**self.scoped_candidate,"signing_seed":"drift"},{**self.scoped_candidate,"admin_lifecycle_enabled":True}):
            with self.assertRaises(ValueError):
                self.configs(ACTIVE,changed,self.backup,self.candidate,self.writer,SHA,FINGERPRINT)
        for changed in ({**self.writer,"candidate_sha256":"a"*64},{**self.writer,"host":"wrong.mongodb.net"}):
            with self.assertRaises(ValueError):
                self.configs(ACTIVE,self.scoped_candidate,self.backup,self.candidate,changed,SHA,FINGERPRINT)
        with self.assertRaises(ValueError):
            self.configs(ACTIVE,self.scoped_candidate,{**self.backup,"reader_sha":"e"*40},self.candidate,self.writer,SHA,FINGERPRINT)


class TransitionTests(unittest.TestCase):
    def setUp(self):
        candidate=b.make_bundle(TARGET,OLD)
        writer=w.make_writer(TARGET,candidate,OLD)
        service,backup=derive(ACTIVE,candidate,SHA,FINGERPRINT)
        self.scoped,self.enabled=a.derive_configs(ACTIVE,service,backup,candidate,writer,SHA,FINGERPRINT)
        self.scope=a.LifecyclePolicy("scope")
        self.enable=a.LifecyclePolicy("enable")
        self.directory=tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.marker=False
        self.backup=True
        self.timer=True
        self.changes=[]
        self.current=copy.deepcopy(RELEASE)
        self.configs={self.current["config"]:copy.deepcopy(ACTIVE)}
        self.fail=False
        self.rollback_bad=False

    def execute(self,policy,active,wanted):
        previous=copy.deepcopy(self.current)
        target={**previous,"config":policy.candidate_config}
        journal=policy.checkpoint(self.directory.name,expected_uid=os.getuid())
        def activate(item):self.changes.append(item);self.current=item
        def callbacks(_):
            if self.current==target:return not self.fail
            return not (self.changes and self.rollback_bad)
        def marker():self.marker=True
        with patch.object(policy,"validate_compose"):
            return policy.activate_lifecycle(previous,target,active=active,wanted=wanted,vault_service={},
               journal=journal,backed_up=lambda:self.backup,enabled_before=lambda:self.marker,
               mark_enabled=marker,backup_timer_ready=lambda:self.timer,
               custody_ready=lambda:True,image_admitted=lambda _:True,observe=lambda:self.current,
               public_sha=lambda:self.current["source_sha"],load_config=lambda path:copy.deepcopy(self.configs[path]),
               stage_config=lambda path,config:self.configs.update({path:copy.deepcopy(config)}),
               compose_config=lambda _: {},preflight=lambda _:True,callbacks_ready=callbacks,activate=activate)

    def test_scope_and_enable_keep_same_image_and_require_marker(self):
        self.execute(self.scope,ACTIVE,self.scoped)
        self.assertEqual(self.current["config"],a.WRITER_CONFIG)
        self.assertFalse(self.marker)
        self.execute(self.enable,self.scoped,self.enabled)
        self.assertEqual(self.current["config"],a.ENABLED_CONFIG)
        self.assertTrue(self.marker)
        self.assertEqual([x["digest"] for x in self.changes],[RELEASE["digest"]]*2)

    def test_enable_failure_rolls_back_only_to_scoped_writer_disabled(self):
        self.execute(self.scope,ACTIVE,self.scoped)
        self.changes.clear()
        self.fail=True
        with self.assertRaises(AtlasTransitionBlocked):
            self.execute(self.enable,self.scoped,self.enabled)
        self.assertEqual([x["config"] for x in self.changes],[a.ENABLED_CONFIG,a.WRITER_CONFIG])
        self.assertTrue(self.marker)
        self.assertFalse(self.configs[self.current["config"]]["admin_lifecycle_enabled"])

    def test_timer_missing_or_legacy_after_marker_blocks_cutover(self):
        self.execute(self.scope,ACTIVE,self.scoped)
        self.changes.clear()
        self.timer=False
        with self.assertRaises(ValueError):self.execute(self.enable,self.scoped,self.enabled)
        self.assertEqual(self.changes,[])
        self.assertFalse(self.marker)
        self.current=copy.deepcopy(RELEASE)
        self.marker=True
        with self.assertRaises(ValueError):self.execute(self.scope,ACTIVE,self.scoped)
        self.assertEqual(self.changes,[])

    def test_no_direct_enable_or_image_change(self):
        with self.assertRaises(AtlasTransitionBlocked):
            self.enable.check_pair(RELEASE,{**RELEASE,"config":a.ENABLED_CONFIG})
        with self.assertRaises(AtlasTransitionBlocked):
            self.scope.check_pair(RELEASE,{**RELEASE,"config":a.WRITER_CONFIG,"source_sha":"f"*40})
        with self.assertRaises(ValueError):
            self.execute(self.scope,ACTIVE,{**self.scoped,"signing_seed":"drift"})
        self.assertEqual(self.changes,[])

if __name__=="__main__":unittest.main()
