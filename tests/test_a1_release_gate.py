"""Existing signed Chronicle consumer behind durable staged intent; no live IO."""
import functools
from contextlib import nullcontext
from pathlib import Path
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_release_gate as g
import a1_component_consumer as c
import a1_component_package as p
from test_a1_component_consumer import fixture,DATA,SHA

VAULT="ocid1.vault.oc1.eu-frankfurt-1.synthetic"


def release(gen, byte, contract=p.digest(DATA)):
    return {"generation":gen,"source_sha":byte*40,"image_digest":"sha256:"+byte*64,
            "contract_digest":contract}


class GateTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        path=Path(self.temp.name)
        self.store=c.Store(path,os.geteuid())
        self.gate=g.Journal(self.store)
        slot=path/p.COMPONENT;slot.mkdir(mode=0o700)
        self.slot=c.Store(slot,os.geteuid())
        with self.slot.lock():self.slot.install(*fixture(DATA))
        self.tx=g.transaction("chronicles-api",release(2,"b"),release(1,"a"))
        self.gate.initialize()
        self.calls=[]

    def tearDown(self):
        self.temp.cleanup()

    def actual_consumer(self,runner=None):
        def run(args,**kwargs):
            self.calls.append(args)
            self.assertEqual(self.gate.load()["active"]["phase"],"applying")
            self.assertEqual(args[-1],"staging")
            marker="CHRONICLES_API_OCI_STAGING_SMOKE_OK digest="+args[-3]
            return subprocess.CompletedProcess(args,0,marker+"\n","")
        return functools.partial(c.deploy_staging,observe=lambda _:(SHA,p.digest(DATA)),
                                 runner=runner or run)

    def verify(self,tx,outcome="committed"):
        return g.expected_receipt(tx,outcome)

    def apply(self,tx=None,**kwargs):
        return self.gate.apply_chronicles(tx or self.tx,self.slot,VAULT,
            admit=kwargs.get("admit",g.admission_receipt),
            observe_predecessor=kwargs.get("observe",lambda t:self.verify(t,"predecessor-verified")))

    def test_existing_signed_publisher_requires_external_exact_terminal(self):
        publisher=self.actual_consumer()
        with patch.object(c,"deploy_staging",side_effect=publisher):
            self.assertEqual(self.apply(),"awaiting-authenticated-verification")
            self.assertEqual(len(self.calls),1)
            self.assertEqual(self.gate.load()["active"]["phase"],"awaiting-verification")
            with self.assertRaises(p.Blocked):self.apply()
            # local smoke/boolean, another generation or fake numeric booleans can't settle.
            for bad in (True,{"health":True},self.verify({**self.tx,"id":"0"*64}),
                        {**self.verify(self.tx),"authenticated_journey":1}):
                with self.assertRaises(p.Blocked):self.gate.settle(self.tx,verify_actual=lambda _:bad)
            self.assertEqual(self.gate.settle(self.tx,verify_actual=self.verify),"committed")
            self.assertIsNone(self.gate.load()["active"])
            with self.assertRaises(p.Blocked):self.apply()
            other=g.transaction("chronicles-api",release(3,"c"),release(1,"a"))
            with self.assertRaises(p.Blocked):self.apply(other)
            next_tx=g.transaction("chronicles-api",release(3,"c"),release(2,"b"))
            self.assertEqual(self.apply(next_tx),"awaiting-authenticated-verification")
            self.assertEqual(len(self.calls),2)

    def test_failed_real_publisher_keeps_intent_and_no_blind_retry(self):
        def fail(args,**kwargs):return subprocess.CompletedProcess(args,1,"","")
        with patch.object(c,"deploy_staging",side_effect=self.actual_consumer(fail)) as publisher:
            with self.assertRaises(p.Blocked):self.apply()
            self.assertEqual(self.gate.load()["active"]["phase"],"applying")
            with self.assertRaises(p.Blocked):self.apply()
            self.assertEqual(publisher.call_count,1)
            self.assertEqual(self.gate.settle(self.tx,verify_actual=lambda t:self.verify(t,"rolled-back")),"rolled-back")
            with self.assertRaises(p.Blocked):self.apply()
            repeated=g.transaction("chronicles-api",release(3,"b"),release(1,"a"))
            with self.assertRaises(p.Blocked):self.apply(repeated)

    def test_registered_lineage_after_rollback_for_both_lanes(self):
        # An exact failed candidate can never reset generation or predecessor.
        # Exercise the actual shared Journal and adapter entry, not a mock gate.
        root=Path(self.temp.name)
        for lane in ("registered-tactical", "registered-tactics"):
            with self.subTest(lane=lane):
                original=g.transaction(lane,release(3,"b"),release(1,"a"))
                def apply(tx, admit=g.admission_receipt):
                    return self.gate.apply_registered(tx,root,admit=admit,
                        observe_predecessor=lambda t:self.verify(t,"predecessor-verified"),
                        host_guard=nullcontext)
                with patch("a1_registered_release_adapter.switch",return_value="registered-api-ready") as switch:
                    self.assertEqual(apply(original),"awaiting-authenticated-verification")
                    self.assertEqual(self.gate.rollback_registered(original,root,
                        admit=g.admission_receipt,
                        verify_failure=lambda t:{"transaction":t["id"],"release":t["candidate"],
                            "outcome":"candidate-failed","authenticated_journey":False,"health":True},
                        host_guard=nullcontext),"awaiting-authenticated-rollback-verification")
                    self.assertEqual(self.gate.settle(original,verify_actual=lambda t:self.verify(t,"rolled-back")),"rolled-back")
                    terminal=self.gate.load()
                    self.assertEqual(switch.call_count,2)
                    invalid=(g.transaction(lane,release(2,"c"),release(1,"a")),
                             g.transaction(lane,release(4,"c"),release(2,"a")),
                             g.transaction(lane,release(4,"c"),release(1,"d")),
                             g.transaction(lane,release(4,"b"),release(1,"a")))
                    for tx in invalid:
                        with self.assertRaises(p.Blocked):
                            apply(tx,admit=lambda _:self.fail("invalid lineage reached admission"))
                        self.assertEqual(self.gate.load(),terminal)
                        self.assertEqual(switch.call_count,2)
                    valid=g.transaction(lane,release(4,"c"),release(1,"a"))
                    self.assertEqual(apply(valid),"awaiting-authenticated-verification")
                    self.assertEqual(self.gate.settle(valid,verify_actual=self.verify),"committed")
                    self.assertEqual(switch.call_count,3)
                    self.assertEqual(self.gate.load()["terminal"][lane],{"transaction":valid,"outcome":"committed"})

    def test_predecessor_admission_and_lane_before_publisher(self):
        with patch.object(c,"deploy_staging",side_effect=AssertionError):
            for kwargs in ({"admit":lambda _:False},{"admit":lambda t:{**g.admission_receipt(t),"backup_verified":1}},{"observe":lambda _:None},
                           {"observe":lambda t:{**self.verify(t,"predecessor-verified"),"health":1}}):
                with self.assertRaises(p.Blocked):self.apply(**kwargs)
            with self.assertRaises(p.Blocked):self.apply(g.transaction("identity",release(2,"b"),release(1,"a")))
            with self.assertRaises(p.Blocked):self.apply({**self.tx,"environment":"production"})
        self.assertIsNone(self.gate.load()["active"])

    def test_global_lease_precedes_local_component_and_other_lane_blocks(self):
        with patch.object(c,"deploy_staging",side_effect=AssertionError):
            with self.store.lock():
                with self.assertRaises(BlockingIOError):self.apply()
            # A different publisher has a durable active intent. The stable
            # Chronicle entry cannot acquire it, even with no kernel owner.
            data=self.gate.load()
            other=g.transaction("identity",release(2,"d"),release(1,"c"))
            data["active"]={"transaction":other,"phase":"prepared"}
            self.gate._save(data)
            with self.assertRaises(p.Blocked):self.apply()
            with self.assertRaises(p.Blocked):self.gate.settle(other,verify_actual=self.verify)
            self.assertEqual(self.gate.settle(other,verify_actual=lambda t:self.verify(t,"rolled-back")),"rolled-back")

    def test_missing_corrupt_journal_never_initialized_by_apply(self):
        self.gate.path.unlink()
        with patch.object(c,"deploy_staging",side_effect=AssertionError):
            with self.assertRaises(FileNotFoundError):self.apply()
            self.assertFalse(self.gate.path.exists())
            self.gate.initialize()
            self.gate.path.chmod(0o600);self.gate.path.write_text("{}")
            self.gate.path.chmod(0o400)
            with self.assertRaises(p.Blocked):self.apply()
            self.assertEqual(self.gate.path.read_text(),"{}")

    @unittest.skipUnless(hasattr(os,"fork"),"requires native fork")
    def test_sigkill_in_real_publisher_recovered_by_observation(self):
        def killed(args,**kwargs):os.kill(os.getpid(),signal.SIGKILL)
        pid=os.fork()
        if pid==0:
            try:
                with patch.object(c,"deploy_staging",side_effect=self.actual_consumer(killed)):
                    self.apply()
            finally:os._exit(5)
        _,status=os.waitpid(pid,0)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status),signal.SIGKILL)
        self.assertEqual(self.gate.load()["active"]["phase"],"applying")
        with patch.object(c,"deploy_staging",side_effect=AssertionError):
            with self.assertRaises(p.Blocked):self.apply()
            self.assertEqual(self.gate.settle(self.tx,verify_actual=self.verify),"committed")

if __name__=="__main__":unittest.main()
