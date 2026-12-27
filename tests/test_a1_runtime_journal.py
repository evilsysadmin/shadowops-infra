import json
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import a1_runtime_reconcile as model
from a1_runtime_rehearsal import Rehearsal, Busy


def receipt(release, result="pass"):
    return {"release": release, "result": result}


class LocalCrashRehearsalTests(unittest.TestCase):
    def setUp(self):
        scenario = json.loads((Path(__file__).parent / "fixtures/a1-runtime/prepare.json").read_text())
        self.d, self.e = scenario["desired"], scenario["evidence"]
        self.a, self.b = self.d["expected_previous"], self.d["candidate"]
        self.store = Rehearsal.create(self.a)
        self.addCleanup(shutil.rmtree, self.store.path)
        self.original_save = (self.store.path / "save.json").read_bytes()

    def action(self, expected):
        result = self.store.next(self.d, self.e)
        self.assertEqual(result["action"], expected, result)
        self.assertFalse(result["mutation_authorized"])
        self.assertEqual((self.store.path / "save.json").read_bytes(), self.original_save)
        return result

    def kill_at(self, stage):
        # Only this disposable helper child is killed. Actual service is a
        # local JSON fixture; no Docker, OS services or user processes touched.
        program = '''
import json, os, signal, sys
sys.path.insert(0, sys.argv[1])
from a1_runtime_rehearsal import Rehearsal
s=Rehearsal(sys.argv[2]); desired,evidence=json.loads(sys.argv[3]); stage=sys.argv[4]
def fault(actual):
    if actual==stage: os.kill(os.getpid(),signal.SIGKILL)
s.next(desired,evidence,fault=fault)
'''
        r = subprocess.run([sys.executable, "-B", "-c", program, str(SCRIPTS), str(self.store.path),
                            json.dumps([self.d, self.e]), stage], timeout=10, capture_output=True)
        self.assertEqual(r.returncode, -signal.SIGKILL, r.stderr)
        self.store = Rehearsal(self.store.path)  # process restart reads durable files
        self.assertEqual((self.store.path / "save.json").read_bytes(), self.original_save)

    def test_kill_before_journal_rename_then_same_admission(self):
        self.kill_at("synced-before-replace:journal.json")
        self.assertIsNone(self.store.read("journal.json", optional=True))
        self.action("prepare-journal")
        self.assertEqual(self.store.observe()["fixture_mutations"], 0)

    def test_kill_after_durable_apply_intent_never_replay_unknown_outcome(self):
        self.action("prepare-journal")
        self.kill_at("durable-intent:applying")
        self.assertEqual(self.store.read("journal.json")["phase"], "applying")
        self.action("observe-hold")
        self.action("observe-hold")
        self.assertEqual(self.store.observe()["fixture_mutations"], 0)

    def test_kill_after_fixture_apply_recover_without_second_apply(self):
        self.action("prepare-journal")
        self.kill_at("durable-fixture:applying")
        self.assertEqual(self.store.observe()["fixture_mutations"], 1)
        self.action("verify-candidate")
        self.e["journey"] = receipt(self.b)
        self.action("record-commit")
        self.action("noop")
        self.assertEqual(self.store.observe()["fixture_mutations"], 1)

    def test_failed_auth_journey_and_kill_after_rollback_fixture_no_replay(self):
        self.action("prepare-journal")
        self.action("prepare-apply")
        self.e["journey"] = receipt(self.b, "fail")
        self.kill_at("durable-fixture:rolling-back")
        self.assertEqual(self.store.observe()["observed"]["release"], self.a)
        self.assertEqual(self.store.observe()["fixture_mutations"], 2)
        self.action("observe-hold")
        self.e["rollback_journey"] = receipt(self.a)
        self.action("record-rollback")
        self.action("hold")
        self.assertEqual(self.store.observe()["fixture_mutations"], 2)

    def test_kill_after_rollback_intent_holds_without_blind_restore(self):
        self.action("prepare-journal")
        self.action("prepare-apply")
        self.e["journey"] = receipt(self.b, "fail")
        self.kill_at("durable-intent:rolling-back")
        self.action("observe-hold")
        self.assertEqual(self.store.observe()["fixture_mutations"], 1)

    def test_lock_held_by_other_process_refuses_second_worker(self):
        program = '''
import sys
sys.path.insert(0, sys.argv[1])
from a1_runtime_rehearsal import Rehearsal
with Rehearsal(sys.argv[2]).locked():
    print("held",flush=True)
    sys.stdin.readline()
'''
        p = subprocess.Popen([sys.executable, "-B", "-c", program, str(SCRIPTS), str(self.store.path)],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            # Child startup is immediate; use bounded select, not a sleep race.
            import select
            self.assertTrue(select.select([p.stdout], [], [], 5)[0])
            self.assertEqual(p.stdout.readline().strip(), "held")
            with self.assertRaises(Busy):
                self.store.next(self.d, self.e)
            self.assertEqual(self.store.observe()["fixture_mutations"], 0)
        finally:
            p.communicate(input="release\n", timeout=5)
        self.action("prepare-journal")

    def test_corrupt_journal_and_nonfixture_directory_fail_closed(self):
        self.action("prepare-journal")
        f = self.store.path / "journal.json"
        f.write_text("malformed")
        with self.assertRaises(model.Invalid):
            self.store.next(self.d, self.e)
        self.assertEqual(self.store.observe()["fixture_mutations"], 0)
        with self.assertRaises(model.Invalid):
            Rehearsal(Path("/tmp"))


if __name__ == "__main__":
    unittest.main()
