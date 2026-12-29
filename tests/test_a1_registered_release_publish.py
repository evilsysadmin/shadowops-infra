from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_registered_release_publish as publisher
import a1_registered_release_data as data
import a1_component_package as pkg
import a1_release_gate as gate
import a1_component_consumer as component
import a1_registered_release_adapter as registered

LANE="registered-tactical"
PROJECT=registered.LANES[LANE]

class PublisherTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo=Path(self.temp.name)
        self.git("init","-q")
        self.git("config","user.name","Fixture")
        self.git("config","user.email","fixture@example.invalid")
        for path in (f"config/projects/{PROJECT}.json",f"config/registered-backends/{PROJECT}.json"):
            dest=self.repo/path
            dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes((ROOT/path).read_bytes())
        self.path=self.repo/data.desired_path(LANE)
        self.path.parent.mkdir(parents=True)
        contract=registered.contract_digest(PROJECT,self.repo)
        def release(n,letter):
            return {"generation":n,"source_sha":letter*40,"image_digest":"sha256:"+letter*64,
                    "contract_digest":contract}
        self.tx=gate.transaction(LANE,release(2,"b"),release(1,"a"))
        self.raw=data.encode(self.tx)
    def git(self,*args):
        return subprocess.check_output(["git","-C",str(self.repo),*args],stderr=subprocess.DEVNULL).decode().strip()
    def commit(self):
        self.git("add","-A")
        self.git("commit","-qm","fixture")
        return self.git("rev-parse","HEAD")
    def test_absence_and_exact_tracked_bytes(self):
        sha=self.commit()
        self.path.write_bytes(self.raw)
        self.assertIsNone(publisher.build(self.repo,sha,LANE))
        sha=self.commit()
        self.path.write_bytes(b"not tracked")
        self.assertEqual(publisher.build(self.repo,sha,LANE),self.raw)
        other=self.repo/f"config/projects/{PROJECT}.json"
        other.write_bytes(other.read_bytes()+b" ")
        with self.assertRaises(pkg.Blocked):publisher.build(self.repo,sha,LANE)
    def test_invalid_or_symlink_never_signed(self):
        self.path.write_bytes(self.raw+b" ")
        sha=self.commit()
        with self.assertRaises(pkg.Blocked):publisher.build(self.repo,sha,LANE)
        self.path.unlink()
        self.path.symlink_to("../projects/"+PROJECT+".json")
        sha=self.commit()
        with self.assertRaises(ValueError):publisher.build(self.repo,sha,LANE)
    def test_fixed_public_transport(self):
        sha="a"*40
        paths=[]
        def get(url,limit):
            paths.append(url)
            if url.endswith("/git/ref/heads/main"):
                return component.canonical({"ref":"refs/heads/main","object":{"type":"commit","sha":sha}})
            if url.endswith(data.desired_path(LANE)):
                return self.raw
            if url.endswith("/attestations/"+pkg.digest(self.raw)+"?per_page=5"):
                return component.canonical({"attestations":[{"bundle":{"test":"public"}}]})
            self.fail("unexpected URL")
        with patch.object(data,"verify_signed",side_effect=AssertionError):
            calls=[]
            def verify(raw,bundle,source,signer):
                calls.append((raw,bundle,source,signer));return True
            self.assertEqual(data.fetch_signed(LANE,get=get,verify=verify),self.tx)
            self.assertEqual(calls,[(self.raw,b'{"test":"public"}\n',sha,data.SIGNER)])
        self.assertEqual(len(paths),5)
        for malformed in ({"attestations":[]},{"attestations":[{"bundle":{"test":"x"}}]*6},
                          {"attestations":[{"bundle":"external-url"}]}):
            def bad(url,limit):
                return component.canonical(malformed) if "/attestations/" in url else get(url,limit)
            with self.assertRaises(pkg.Blocked):data.fetch_signed(LANE,get=bad,verify=lambda *_:True)
        with self.assertRaises(pkg.Blocked):data.fetch_signed("../production",get=get,verify=lambda *_:True)

if __name__=="__main__":
    unittest.main()
