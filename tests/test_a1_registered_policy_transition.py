import os
import sys
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import a1_registered_policy_transition as p

WRAPPER=b"fixed-wrapper"
RULE=b"fixed-sudo-rule"
LOCK=b"fixed-dependency-lock"
def files(sha,changed=b"before"):
    result={name:b"module" for name in p.MODULES}
    result["a1_registered_backup_remote.py"]=changed
    result[p.LOCKFILE]=LOCK
    m={"source_sha":sha,"files":{name:p.digest(result[name]) for name in p.MODULES},
       "wrapper_sha256":p.digest(WRAPPER),"sudoers_sha256":p.digest(RULE),"dependency_sha256":p.digest(LOCK)}
    result["manifest.json"]=(json.dumps(m,sort_keys=True)+"\n").encode()
    return result

class Transition(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        base=Path(self.temp.name);self.uid=os.geteuid()
        self.live=base/"live";self.stage=base/"stage";state=base/"state";state.mkdir(mode=0o700)
        self.intent=state/"intent.json"
        self.old=files("a"*40);self.new=files("b"*40,b"after")
        self.od=p.digest(self.old["manifest.json"]);self.nd=p.digest(self.new["manifest.json"])
        p.write_generation(self.live,self.old,self.uid);p.write_generation(self.stage,self.new,self.uid)
        self.idle=Mock(return_value=True);self.fence=Mock(return_value=True);self.verify=Mock(return_value=True)
    def admit(self,**params):
        args=dict(old_manifest_digest=self.od,new_manifest_digest=self.nd,source="b"*40,
                  verify_bundle=Mock(return_value=True),approved=True,wrapper=WRAPPER,sudoers=RULE)
        return p.admit(self.old,self.new,**{**args,**params})
    def apply(self,**params):
        args=dict(previous=self.old,candidate=self.new,old_digest=self.od,new_digest=self.nd,
                  idle=self.idle,fence=self.fence,verify=self.verify)
        return p.transition(self.live,self.stage,self.intent,self.uid,**{**args,**params})
    def state(self):return p.recovery_state(self.live,self.stage,self.intent,self.uid)
    def test_shared_import_lease_excludes_policy_exchange(self):
        lock=self.intent.parent/"policy-generation.lock"
        with p.generation_guard(lock,self.uid,exclusive=False):
            with p.generation_guard(lock,self.uid,exclusive=False):
                with self.assertRaises(BlockingIOError):
                    with p.generation_guard(lock,self.uid,exclusive=True):self.fail("exclusive admitted")
        with p.generation_guard(lock,self.uid,exclusive=True):
            with self.assertRaises(BlockingIOError):
                with p.generation_guard(lock,self.uid,exclusive=False):self.fail("import admitted")
    def test_exact_owner_signer_and_boundary(self):
        signer=Mock(return_value=True)
        self.assertEqual(self.admit(verify_bundle=signer),(self.od,self.nd))
        signed=p.authorization(p.tree(self.old),p.tree(self.new),self.od,self.nd)
        signer.assert_called_once_with(signed,"b"*40,p.digest(signed))
        self.assertEqual(json.loads(signed)["previous_manifest_sha256"],self.od)
        for bad in ({"approved":False},{"verify_bundle":Mock(return_value=False)},{"wrapper":b"foreign"},
                    {"source":"c"*40},{"new_manifest_digest":"c"*64}):
            with self.assertRaises(p.Blocked):self.admit(**bad)
    def test_atomic_durable_success_and_previous_retained(self):
        self.admit();self.assertEqual(self.apply(),"committed")
        self.assertEqual(p.read_generation(self.live,self.uid),self.new)
        self.assertEqual(p.read_generation(self.stage,self.uid),self.old)
        self.assertEqual(self.state(),"committed")
        with self.assertRaises(p.Blocked):self.apply()
    def test_failed_candidate_rolls_back_exactly(self):
        self.verify.return_value=False
        with self.assertRaises(p.Blocked):self.apply()
        self.assertEqual(self.state(),"rolled-back")
        self.assertEqual(p.read_generation(self.live,self.uid),self.old)
    def test_active_journal_and_stale_fence_block_without_intent(self):
        self.idle.return_value=False
        with self.assertRaises(p.Blocked):self.apply()
        self.assertFalse(self.intent.exists())
        self.idle.return_value=True;self.fence.return_value=False
        with self.assertRaises(p.Blocked):self.apply()
        self.assertFalse(self.intent.exists())
    def test_extra_file_and_symlink_block(self):
        extra=self.stage/"foreign";extra.write_bytes(b"evil")
        with self.assertRaises(p.Blocked):self.apply()
        extra.unlink()
        target=self.stage/"a1_registered_backup_remote.py"
        target.unlink();target.symlink_to(self.live/target.name)
        with self.assertRaises(p.Blocked):self.apply()
    def test_crash_before_swap_is_observation_only(self):
        def crash(phase):
            if phase=="prepared":raise SystemExit(77)
        with self.assertRaises(SystemExit):self.apply(checkpoint=crash)
        self.assertEqual(self.state(),"prepared-before-swap")
        self.assertEqual(p.read_generation(self.live,self.uid),self.old)
    def test_crash_after_swap_observes_both_exact_generations(self):
        def crash(phase):
            if phase=="exchanged":raise SystemExit(77)
        with self.assertRaises(SystemExit):self.apply(checkpoint=crash)
        self.assertEqual(self.state(),"swapped-awaiting-verification")
        self.assertEqual(p.read_generation(self.stage,self.uid),self.old)
    def test_explicit_recovery_restores_only_prepared_predecessor(self):
        for phase in ("prepared","exchanged"):
            with self.subTest(phase=phase),tempfile.TemporaryDirectory() as name:
                base=Path(name);live=base/"live";stage=base/"stage";state=base/"state";state.mkdir(mode=0o700);intent=state/"intent.json"
                p.write_generation(live,self.old,self.uid);p.write_generation(stage,self.new,self.uid)
                def crash(at):
                    if at==phase:raise SystemExit(77)
                with self.assertRaises(SystemExit):p.transition(live,stage,intent,self.uid,previous=self.old,candidate=self.new,old_digest=self.od,new_digest=self.nd,idle=self.idle,fence=self.fence,verify=self.verify,checkpoint=crash)
                self.assertEqual(p.recover_prepared(live,stage,intent,self.uid,idle=self.idle),"rolled-back")
                self.assertEqual(p.read_generation(live,self.uid),self.old)
                self.assertEqual(p.recover_prepared(live,stage,intent,self.uid,idle=self.idle),"rolled-back")
        self.apply()
        with self.assertRaises(p.Blocked):p.recover_prepared(self.live,self.stage,self.intent,self.uid,idle=self.idle)
    def test_crash_after_verification_does_not_infer_commit(self):
        def crash(phase):
            if phase=="verified":raise SystemExit(77)
        with self.assertRaises(SystemExit):self.apply(checkpoint=crash)
        self.assertEqual(self.state(),"swapped-awaiting-verification")

if __name__=="__main__":unittest.main()
