"""Real independent processes and crash recovery in a private temp fixture."""
import json
from pathlib import Path
import shutil
import selectors
import subprocess
import sys
import unittest
from contextlib import contextmanager

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import a1_shared_mutation_rehearsal as model
A,B=model.LANES

def receipt(lane,generation,outcome='committed'):
    return {'lane':lane,'generation':generation,'outcome':outcome,'fixture_verified':True,
            'observation':'exact-candidate' if outcome=='committed' else 'exact-predecessor'}

class SharedGateTests(unittest.TestCase):
    def setUp(self):
        self.gate=model.Gate.create();self.addCleanup(shutil.rmtree,self.gate.path);self.addCleanup(self.gate.close)

    @contextmanager
    def publisher(self,phase):
        # Independent interpreter, same private fixture. No shell, host resource
        # or live publisher; child holds global kernel lock until killed.
        code="""import sys
sys.path.insert(0,sys.argv[1])
from a1_shared_mutation_rehearsal import Gate,LANES
gate=Gate(sys.argv[2])
with gate.held() as lease:
 assert lease.begin(LANES[0],1)=='prepared'
 if sys.argv[3]=='applying':lease.applying(LANES[0],1)
 print('HELD',flush=True)
 sys.stdin.read()
"""
        p=subprocess.Popen([sys.executable,'-B','-c',code,str(ROOT/'scripts'),str(self.gate.path),phase],
                           stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(p.stdout,selectors.EVENT_READ)
                self.assertTrue(selector.select(timeout=5),'publisher did not hold the fixture lock')
            self.assertEqual(p.stdout.readline().strip(),'HELD')
            yield p
        finally:
            if p.poll() is None:p.kill()
            p.wait(timeout=5);p.stdin.close();p.stdout.close();p.stderr.close()

    def test_independent_publishers_share_kernel_lock_and_crash_intent(self):
        with self.publisher('applying') as p:
            with self.assertRaisesRegex(model.Busy,'shared-gate-busy'):
                with self.gate.held():pass
            p.kill();self.assertLess(p.wait(timeout=5),0)
        with self.gate.held() as lease:
            self.assertEqual(lease.begin(B,1),'recover-first')
            self.assertEqual(lease.begin(A,1),'recover-first')
            with self.assertRaisesRegex(model.Blocked,'wrong-or-recovered-intent-no-replay'):lease.applying(A,1)
            with self.assertRaises(model.Blocked):lease.finish(A,1,receipt(A,1))
            with self.assertRaises(model.Blocked):lease.recover(B,1,receipt(B,1))
            with self.assertRaises(model.Blocked):lease.recover(A,1,{**receipt(A,1),'fixture_verified':False})
            lease.recover(A,1,receipt(A,1,'rolled-back'))
            self.assertEqual(lease.begin(A,1),'terminal-or-stale')
            self.assertEqual(lease.begin(B,1),'prepared')
            lease.applying(B,1);lease.finish(B,1,receipt(B,1))
        self.assertEqual(self.gate.load()['terminal'][B],{'generation':1,'result':'committed'})

    def test_prepared_crash_requires_exact_prior_observation_no_replay(self):
        with self.publisher('prepared') as p:p.kill();p.wait(timeout=5)
        with self.gate.held() as lease:
            self.assertEqual(lease.begin(B,1),'recover-first')
            with self.assertRaises(model.Blocked):lease.applying(A,1)
            with self.assertRaisesRegex(model.Blocked,'prepared-intent-cannot-commit'):lease.recover(A,1,receipt(A,1))
            lease.recover(A,1,receipt(A,1,'rolled-back'))
            self.assertEqual(lease.begin(B,1),'prepared')

    def test_lease_cannot_write_after_kernel_lock_released(self):
        with self.gate.held() as lease:pass
        with self.assertRaisesRegex(model.Blocked,'lease-not-held'):lease.begin(A,1)

    def test_missing_or_untrusted_journal_never_initialized_again(self):
        path=self.gate.path/'journal.json';path.unlink()
        with self.assertRaises(FileNotFoundError):model.Gate(self.gate.path)
        path.symlink_to('/dev/null')
        with self.assertRaises(OSError):model.Gate(self.gate.path)

    def test_stale_terminal_generation_and_cross_owner_failure_closed(self):
        with self.gate.held() as lease:
            with self.assertRaises(model.Blocked):lease.begin('production',1)
            self.assertEqual(lease.begin(A,2),'prepared')
            lease.applying(A,2)
            with self.assertRaises(model.Blocked):lease.finish(A,2,{**receipt(A,2),'observation':'exact-predecessor'})
            lease.finish(A,2,receipt(A,2))
            self.assertEqual(lease.begin(A,1),'terminal-or-stale')
            self.assertEqual(lease.begin(A,2),'terminal-or-stale')
            self.assertEqual(lease.begin(A,3),'prepared')

    def test_corrupt_or_lost_metadata_is_not_treated_as_open_gate(self):
        path=self.gate.path/'journal.json'
        path.write_text('{"schema":1,"schema":1,"active":null,"terminal":{}}')
        with self.gate.held() as lease:
            with self.assertRaisesRegex(model.Blocked,'duplicate-journal-key'):lease.begin(A,1)
        self.assertEqual(path.read_text(),'{"schema":1,"schema":1,"active":null,"terminal":{}}')

if __name__=='__main__':unittest.main()
