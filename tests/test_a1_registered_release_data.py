from datetime import datetime, timedelta, timezone
from pathlib import Path
import copy
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_registered_release_data as data
import a1_release_gate as gate
import a1_component_package as pkg
import a1_component_consumer as component

NOW=datetime(2026,12,29,tzinfo=timezone.utc)
SHA="a"*40
DIGEST="sha256:"+"d"*64

def release(gen,letter):
    return {"generation":gen,"source_sha":letter*40,"image_digest":"sha256:"+letter*64,
            "contract_digest":"sha256:"+"c"*64}

class DataTest(unittest.TestCase):
    def setUp(self):
        self.tx=gate.transaction("registered-tactical",release(2,"b"),release(1,"a"))
        self.raw=data.encode(self.tx)
        self.backup={"transaction":self.tx["id"],"release":self.tx["predecessor"],
            "scope":"tactical-shadowops","backup_sha256":DIGEST,"restored_sha256":DIGEST,
            "ciphertext_sha256":"sha256:"+"e"*64,"remote_readback_verified":True,"retention_rule_observed":True,
            "created_at":(NOW-timedelta(hours=1)).isoformat().replace("+00:00","Z"),
            "retained_until":(NOW+timedelta(days=8)).isoformat().replace("+00:00","Z"),
            "custody_verified":True,"restore_verified":True,"scope_isolated":True}

    def test_strict_data_only(self):
        self.assertEqual(data.decode(self.raw),self.tx)
        row={"schema":1,"transaction":self.tx}
        for key in ("path","command","url","permissions","env","backup","authenticated_journey"):
            with self.assertRaises(pkg.Blocked):data.decode(component.canonical({**row,key:True}))
        for raw in (self.raw+b" ",self.raw.replace(b'"schema":1',b'"schema":1,"schema":1'),
                    component.canonical({**row,"schema":True}),b"["*4000,b"x"*4097,
                    component.canonical({**row,"transaction":None})):
            with self.assertRaises(pkg.Blocked):data.decode(raw)
        for lane in ("identity","chess","chronicles-api"):
            with self.assertRaises(pkg.Blocked):data.encode(gate.transaction(lane,release(2,"b"),release(1,"a")))

    def test_exact_main_and_signer(self):
        calls=[]
        def verify(*args):
            calls.append(args)
            return True
        self.assertEqual(data.admit_signed(self.raw,b"bundle",SHA,"registered-tactical",
                                          current_main=lambda:SHA,verify=verify),self.tx)
        self.assertEqual(calls,[(self.raw,b"bundle",SHA,data.SIGNER)])
        for params in ({"lane":"registered-tactics"},{"verify":lambda *_:1},
                       {"current_main":lambda:"b"*40},{"bundle":b""}):
            args=dict(raw=self.raw,bundle=b"bundle",infra_sha=SHA,lane="registered-tactical",
                      current_main=lambda:SHA,verify=verify)
            with self.assertRaises(pkg.Blocked):data.admit_signed(**{**args,**params})
        heads=iter((SHA,"b"*40))
        with self.assertRaises(pkg.Blocked):data.admit_signed(self.raw,b"bundle",SHA,"registered-tactical",
                                                               current_main=lambda:next(heads),verify=verify)

    def test_fixed_protected_ref_and_sigstore_adapter(self):
        def get(url,limit):
            self.assertEqual(url,"https://api.github.com/repos/evilsysadmin/shadowops-infra/git/ref/heads/main")
            self.assertEqual(limit,32768)
            return component.canonical({"ref":"refs/heads/main","object":{"type":"commit","sha":SHA}})
        self.assertEqual(data.protected_main(get),SHA)
        with self.assertRaises(pkg.Blocked):
            data.protected_main(lambda *_:b'{"ref":"refs/heads/other","object":{}}')
        with patch.object(component,"_verify_blob_provenance",return_value=True) as verifier:
            self.assertTrue(data.verify_signed(self.raw,b"bundle",SHA,data.SIGNER))
            verifier.assert_called_once_with(self.raw,b"bundle",SHA,data.SIGNER)
            with self.assertRaises(pkg.Blocked):data.verify_signed(self.raw,b"bundle",SHA,component.SIGNER)
            self.assertEqual(verifier.call_count,1)

    def admit(self,**params):
        args=dict(verify_image=lambda *a:True,read_backup=lambda _:self.backup,
                  verify_capacity=lambda *a:True,verify_custody=lambda *a:True,now=NOW)
        return data.admission(self.tx,**{**args,**params})

    def test_private_backups_are_exact_fresh_and_retained(self):
        self.assertTrue(gate.admission_matches(self.admit(),self.tx))
        for field,value in (("transaction","bad"),("release",self.tx["candidate"]),
                            ("scope","tactics-of-matthias"),("restored_sha256","sha256:"+"e"*64),
                            ("created_at","2026-12-27T00:00:00Z"),
                            ("created_at","2026-12-29T00:01:00Z"),
                            ("retained_until","2026-12-30T00:00:00Z"),
                            ("restore_verified",1),("scope_isolated",False),
                            ("custody_verified",False),("remote_readback_verified",False),("retention_rule_observed",False),("ciphertext_sha256","invalid"),("scope","synthetic")):
            with self.subTest(field=field):
                with self.assertRaises(pkg.Blocked):self.admit(read_backup=lambda _: {**self.backup,field:value})
        with self.assertRaises(pkg.Blocked):self.admit(read_backup=lambda _:True)
        with self.assertRaises(pkg.Blocked):self.admit(read_backup=lambda _:{**self.backup,"uri":"forbidden"})

    def test_two_independently_verified_images_and_host_evidence(self):
        calls=[]
        def verify(project,v):
            calls.append((project,v))
            return True
        self.admit(verify_image=verify)
        self.assertEqual(calls,[("tactical-shadowops",self.tx["predecessor"]),("tactical-shadowops",self.tx["candidate"])])
        for arg in ("verify_image","verify_capacity","verify_custody"):
            with self.assertRaises(pkg.Blocked):self.admit(**{arg:lambda *a:False})

if __name__=="__main__":unittest.main()
