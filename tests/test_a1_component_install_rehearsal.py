from pathlib import Path
import os
import shutil
import signal
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_component_install_rehearsal as r

class RehearsalTests(unittest.TestCase):
    def setUp(self):
        self.fixture=r.Fixture.create()
        self.addCleanup(shutil.rmtree,self.fixture.path)

    def assert_generation(self,g):
        self.assertEqual(self.fixture.observed(),r.fingerprints(g))

    def test_commit_idempotent_and_next_generation(self):
        self.assertEqual(self.fixture.apply("a"),"noop")
        self.assertEqual(self.fixture.apply("b"),"committed")
        self.assert_generation("b")
        before=(self.fixture.path/"journal").read_bytes()
        self.assertEqual(self.fixture.apply("b"),"noop")
        self.assertEqual((self.fixture.path/"journal").read_bytes(),before)
        self.assertEqual(self.fixture.recover(),"noop")
        self.assertEqual(self.fixture.apply("c"),"committed")
        self.assert_generation("c")

    def test_validation_failure_restores_all_and_refuses_retry(self):
        self.assertEqual(self.fixture.apply("b",validation=False),"rolled-back")
        self.assert_generation("a")
        self.assertEqual(self.fixture.apply("b"),"failed-or-stale-generation")
        self.assertEqual(self.fixture.apply("c"),"committed")
        self.assert_generation("c")

    def crash(self,point,operation):
        code=f"""
import sys,os,signal
sys.path.insert(0,{str(ROOT/'scripts')!r})
from a1_component_install_rehearsal import Fixture
f=Fixture({str(self.fixture.path)!r})
def fault(stage):
    if stage=={point!r}:os.kill(os.getpid(),signal.SIGKILL)
{operation}
"""
        result=subprocess.run([sys.executable,"-B","-c",code],capture_output=True,timeout=10)
        self.assertEqual(result.returncode,-signal.SIGKILL,result.stderr)
        self.fixture=r.Fixture(self.fixture.path)

    def test_sigkill_after_first_replace_rolls_back_mixed_set(self):
        self.crash("after-replace:wrapper.fixture","f.apply('b',fault=fault)")
        self.assertEqual(self.fixture.observed(),{
           r.NAMES[0]:r.fingerprints("b")[r.NAMES[0]],r.NAMES[1]:r.fingerprints("a")[r.NAMES[1]]
        })
        self.assertEqual(self.fixture.apply("c"),"recovery-required")
        self.assertEqual(self.fixture.recover(),"rolled-back")
        self.assert_generation("a")

    def test_sigkill_after_second_replace_never_commits_without_receipt(self):
        self.crash("after-replace:policy.fixture","f.apply('b',fault=fault)")
        self.assert_generation("b")
        self.assertEqual(self.fixture.recover(),"rolled-back")
        self.assert_generation("a")

    def test_sigkill_during_rollback_resumes_known_predecessor_only(self):
        self.crash("after-replace:wrapper.fixture","f.apply('b',fault=fault)")
        self.crash("after-replace:wrapper.fixture","f.recover(fault=fault)")
        self.assertEqual(self.fixture.recover(),"rolled-back")
        self.assert_generation("a")

    def test_unknown_drift_stops_without_journal_or_file_write(self):
        self.crash("after-replace:wrapper.fixture","f.apply('b',fault=fault)")
        self.fixture.write(r.NAMES[1],b"foreign synthetic content")
        journal=(self.fixture.path/"journal").read_bytes()
        observed=self.fixture.observed()
        with self.assertRaisesRegex(r.model.Invalid,"unknown-component-drift"):
            self.fixture.recover()
        self.assertEqual(self.fixture.observed(),observed)
        self.assertEqual((self.fixture.path/"journal").read_bytes(),journal)

    def test_symlink_and_lock_reject(self):
        with self.fixture.locked():
            with self.assertRaises(r.Busy):
                self.fixture.apply("b")
        target=self.fixture.path/r.NAMES[0]
        target.unlink();target.symlink_to("/dev/null")
        with self.assertRaises((OSError,r.model.Invalid)):
            self.fixture.apply("b")

    def test_crash_before_apply_durable_journal_only(self):
        self.crash("durable-phase:prepared","f.apply('b',fault=fault)")
        self.assert_generation("a")
        self.assertEqual(self.fixture.recover(),"rolled-back")
        self.assert_generation("a")

if __name__=="__main__":unittest.main()
