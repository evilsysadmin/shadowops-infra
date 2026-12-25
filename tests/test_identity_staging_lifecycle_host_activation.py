"""Actual phase policy with isolated host state. No provider or real host I/O."""
import copy
from datetime import datetime,timedelta,timezone
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
spec=importlib.util.spec_from_file_location("host_activation",ROOT/"host/identity-atlas-staging-lifecycle-activate.py")
op=importlib.util.module_from_spec(spec)
spec.loader.exec_module(op)
from identity_staging_lifecycle_activation import LifecyclePolicy,WRITER_CONFIG,ENABLED_CONFIG
from identity_staging_lifecycle_candidate_bundle import make_bundle
from identity_staging_lifecycle_writer_bundle import make_writer
from identity_staging_lifecycle_host_candidate import derive
from test_identity_staging_lifecycle_activation import ACTIVE,TARGET,OLD,SHA,FINGERPRINT,RELEASE


class FakeHost:
    def __init__(self):
        self.scope_policy=LifecyclePolicy("scope")
        self.enable_policy=LifecyclePolicy("enable")
        self.release=copy.deepcopy(RELEASE)
        self.files={}
        self.configs={self.release["config"]:copy.deepcopy(ACTIVE)}
        self.candidate=make_bundle(TARGET,OLD)
        self.writer=make_writer(TARGET,self.candidate,OLD)
        self.service,self.backup=derive(ACTIVE,self.candidate,SHA,FINGERPRINT)
        self.when=datetime(2026,12,25,tzinfo=timezone.utc)
        self.restored_at=self.when-timedelta(minutes=1)
        self.marker=False
        self.timer=False
        self.pending=False
        self.failing_probe=None
        self.changes=[]
    def now(self):return self.when
    def read(self,name):return copy.deepcopy(self.files.get(name))
    def write(self,name,value):
        if name in self.files:raise ValueError("overwrite")
        self.files[name]=copy.deepcopy(value)
    def observe(self):return copy.deepcopy(self.release)
    def public_sha(self):return self.release["source_sha"]
    def pending_clear(self):return not self.pending
    def exposed(self):return self.marker
    def load(self,path):return copy.deepcopy(self.configs[path])
    def bundles(self):return copy.deepcopy((self.candidate,self.writer))
    def candidate_config(self):return copy.deepcopy(self.service)
    def backup_config(self):return copy.deepcopy(self.backup)
    def restored(self,backup):
        if backup!=self.backup:raise ValueError("backup")
        return {"created_at":self.restored_at}
    def policy_ready(self):return True
    def stage(self,path,config):
        if path in self.configs and self.configs[path]!=config:raise ValueError("drift")
        self.configs[path]=copy.deepcopy(config)
    def image_admitted(self,item):return True
    def probe(self,item):return item["config"]!=self.failing_probe
    def callbacks_ready(self,callbacks):return True
    def start_timer(self):self.timer=True
    def timer_ready(self):return self.timer
    def transition(self,policy,old,new,active,wanted,vault,custody_ready,backup_ready):
        policy.check_pair(old,new)
        assert custody_ready() and backup_ready()
        assert self.release==old
        if policy.phase=="enable":
            assert self.timer
            self.marker=True
        self.release=copy.deepcopy(new)
        self.changes.append(new["config"])


class HostActivationTests(unittest.TestCase):
    def setUp(self):self.host=FakeHost()
    def run_phase(self,mode):return op.cutover(mode,SHA,FINGERPRINT,host=self.host)
    def test_stage_scope_refresh_enable_idempotent(self):
        self.run_phase("stage-writer")
        self.run_phase("stage-writer")
        self.assertEqual(self.host.changes,[])
        self.assertFalse(self.host.configs[WRITER_CONFIG]["admin_lifecycle_enabled"])
        self.assertTrue(self.host.configs[ENABLED_CONFIG]["admin_lifecycle_enabled"])
        self.run_phase("scope")
        self.run_phase("scope")
        self.assertEqual(self.host.changes,[WRITER_CONFIG])
        with self.assertRaises(ValueError):self.run_phase("enable")
        self.assertFalse(self.host.timer)
        self.host.when+=timedelta(minutes=1)
        self.host.restored_at=self.host.when
        self.run_phase("enable")
        self.run_phase("enable")
        self.assertEqual(self.host.changes,[WRITER_CONFIG,ENABLED_CONFIG])
        self.assertTrue(self.host.marker)
        with self.assertRaises(ValueError):self.run_phase("scope")
    def test_no_scope_without_stage_and_no_enable_without_scope(self):
        for mode in ("scope","enable"):
            with self.assertRaises(ValueError):self.run_phase(mode)
        self.assertEqual(self.host.changes,[])
        self.run_phase("stage-writer")
        with self.assertRaises(ValueError):self.run_phase("enable")
    def test_writer_preflight_failure_and_drift_do_not_mutate_runtime(self):
        self.host.failing_probe=WRITER_CONFIG
        with self.assertRaises(ValueError):self.run_phase("stage-writer")
        self.assertIsNone(self.host.read(op.PLAN))
        self.assertEqual(self.host.changes,[])
        self.host.failing_probe=None
        self.run_phase("stage-writer")
        self.host.configs[ENABLED_CONFIG]["signing_seed"]="drift"
        with self.assertRaises(ValueError):self.run_phase("scope")
        self.assertEqual(self.host.changes,[])
    def test_pending_or_unexpected_image_blocks(self):
        self.run_phase("stage-writer")
        self.host.pending=True
        with self.assertRaises(ValueError):self.run_phase("scope")
        self.host.pending=False
        self.host.release["source_sha"]="f"*40
        with self.assertRaises(ValueError):self.run_phase("scope")
        self.assertEqual(self.host.changes,[])
    def test_scope_receipt_missing_reconcile_exact_state_not_legacy(self):
        self.run_phase("stage-writer")
        self.run_phase("scope")
        del self.host.files[op.SCOPE]
        self.host.when+=timedelta(minutes=2)
        self.run_phase("scope")
        self.assertEqual(self.host.changes,[WRITER_CONFIG])
        with self.assertRaises(ValueError):self.run_phase("enable")
    def test_guest_probe_exact_no_target_or_credential(self):
        seen=[]
        def output(args,timeout):
            seen.append(args)
            return "401"
        self.assertTrue(op.guest_gate(output,True))
        self.assertEqual(len(seen),2)
        for args in seen:
            self.assertIn("{}",args)
            self.assertIn("/dev/null",args)
            self.assertNotIn("--cookie",args)
        self.assertFalse(op.guest_gate(output,False))
        self.assertTrue(op.guest_gate(lambda *a,**k:"404",False))

if __name__=="__main__":unittest.main()
