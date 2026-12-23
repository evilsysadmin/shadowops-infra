from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import copy

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import portal_cutover_binding as binding

SHA="a"*40
IDENTITY="b"*40
PROOF="soc1_"+"c"*43
PKG={"manifest_sha256":"d"*64}
HOLD={"project":binding.portal.PROJECT,"source_sha":SHA,"manifest_sha256":"d"*64,
      "deployment_id":"holding-id","mode":"deny-only","game_ready":False}
PLAN={"bound":False,"config":{"fixed":True}}
PAIR=(SHA,"holding-id")


class PortalBindingTests(unittest.TestCase):
    def fixture(self):
        calls=[]
        snapshots=iter((False,False,True))
        reader=SimpleNamespace(account="account")
        writer=SimpleNamespace(account="account",request=lambda *args: calls.append(args) or
                               (200,{"name":binding.portal.PROJECT}))
        deps=dict(directory=Path("/fixture"),sha=SHA,identity_sha=IDENTITY,
                  expected_holding=HOLD,read_custody=lambda:PROOF,
                  fence=lambda:None,identity_ready=lambda _:None,
                  holding_observe=lambda *_:copy.deepcopy(HOLD))
        return calls,snapshots,reader,writer,deps

    def execute(self,snapshots,reader,writer,deps):
        with patch.object(binding.holding,"verify",return_value=PKG),\
             patch.object(binding.cutover,"owned_snapshot",side_effect=lambda _:next(snapshots)),\
             patch.object(binding.holding,"canonical_holding",side_effect=lambda bound,_:
                               (PAIR,{**PLAN,"bound":bound})):
            return binding.bind_holding(reader,writer,**deps)

    def test_exact_single_binding_payload_and_no_secret_receipt(self):
        calls,snapshots,reader,writer,deps=self.fixture()
        result=self.execute(snapshots,reader,writer,deps)
        self.assertEqual(len(calls),1)
        self.assertEqual(calls[0],("PATCH","/accounts/account/pages/projects/shadowops-universe-staging",
           {"deployment_configs":{"production":{"env_vars":{
              binding.cutover.BINDING:{"type":"secret_text","value":PROOF}}}}}))
        self.assertNotIn(PROOF,str(result))
        self.assertEqual(result["binding"],"configured-unverified")
        self.assertFalse(result["publication_authorized"])

    def test_existing_binding_and_changed_holding_block_without_write(self):
        calls,_,reader,writer,deps=self.fixture()
        with self.assertRaises(binding.BindingBlocked):
            self.execute(iter((True,)),reader,writer,deps)
        self.assertEqual(calls,[])
        calls,snapshots,reader,writer,deps=self.fixture()
        deps["holding_observe"]=lambda *_:{**HOLD,"deployment_id":"other"}
        with self.assertRaises(binding.BindingBlocked):
            self.execute(snapshots,reader,writer,deps)
        self.assertEqual(calls,[])

    def test_invalid_or_changed_private_proof_block(self):
        for values in ((None,), (PROOF,"soc1_"+"x"*43)):
            calls,snapshots,reader,writer,deps=self.fixture()
            values=iter(values)
            deps["read_custody"]=lambda:next(values)
            with self.assertRaises(binding.BindingBlocked):
                self.execute(snapshots,reader,writer,deps)
            self.assertEqual(calls,[])

    def test_configuration_drift_and_uncertain_patch_never_retry(self):
        calls,_,reader,writer,deps=self.fixture()
        with self.assertRaises(binding.BindingBlocked):
            self.execute(iter((False,True)),reader,writer,deps)
        self.assertEqual(calls,[])
        calls,snapshots,reader,writer,deps=self.fixture()
        writer.request=lambda *args: calls.append(args) or (500,{})
        with self.assertRaises(binding.BindingBlocked):
            self.execute(snapshots,reader,writer,deps)
        self.assertEqual(len(calls),1)

    def test_post_patch_holding_denial_rechecked(self):
        calls,snapshots,reader,writer,deps=self.fixture()
        evidence=iter((HOLD,{**HOLD,"game_ready":True}))
        deps["holding_observe"]=lambda *_:next(evidence)
        with self.assertRaises(binding.BindingBlocked):
            self.execute(snapshots,reader,writer,deps)
        self.assertEqual(len(calls),1)


if __name__=="__main__":
    unittest.main()
