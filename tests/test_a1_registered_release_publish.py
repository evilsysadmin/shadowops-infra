from pathlib import Path
import subprocess
import os
import contextlib
import io
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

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
    def run_main(self,sha,output,main):
        env={"GITHUB_REPOSITORY":component.REPO,"GITHUB_REF":"refs/heads/main",
             "GITHUB_SHA":sha,"GITHUB_EVENT_NAME":"push"}
        with patch.object(publisher,"ROOT",self.repo), patch.dict(os.environ,env,clear=True), \
                patch.object(sys,"argv",["publisher","--source",sha,"--lane",LANE,"--output",str(output)]), \
                patch.object(data,"protected_main",side_effect=main) as check, \
                contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            return publisher.main(),check.call_count
    def test_absence_does_not_consult_main_or_produce_signable_bytes(self):
        sha=self.commit()
        output=self.repo/"release-output.json"
        status,calls=self.run_main(sha,output,AssertionError("network must not be used"))
        self.assertEqual((status,calls),(0,0))
        self.assertFalse(output.exists())
    def test_present_requires_current_main_before_and_after(self):
        self.path.write_bytes(self.raw)
        sha=self.commit()
        output=self.repo/"release-output.json"
        self.assertEqual(self.run_main(sha,output,["a"*40]),(1,1))
        self.assertFalse(output.exists())
        self.assertEqual(self.run_main(sha,output,[sha,sha]),(0,2))
        self.assertEqual(output.read_bytes(),self.raw)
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

    def test_hosted_main_read_uses_only_exact_authenticated_get(self):
        route="repos/"+component.REPO+"/git/ref/heads/main"
        url="https://api.github.com/"+route
        sha="a"*40
        payload=component.canonical({"ref":"refs/heads/main","object":{"type":"commit","sha":sha}})
        runner=Mock(return_value=Mock(stdout=payload))
        with patch.dict(os.environ,{"GH_TOKEN":"fixture-only"},clear=True):
            self.assertEqual(data.protected_main(get=lambda u,n:publisher.ci_get_main(u,n,run=runner)),sha)
            runner.assert_called_once_with(["gh","api","--hostname","github.com","--method","GET",route],
                                           capture_output=True,check=True,timeout=30)
            for bad_url,bad_limit in (("https://example.com/",32768),(url,1)):
                with self.assertRaises(pkg.Blocked):publisher.ci_get_main(bad_url,bad_limit,run=runner)
            runner.return_value.stdout=b"x"*32769
            with self.assertRaises(pkg.Blocked):publisher.ci_get_main(url,32768,run=runner)
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaises(pkg.Blocked):publisher.ci_get_main(url,32768,run=runner)
        workflow=(ROOT/".github/workflows/a1-registered-release-data.yml").read_text()
        self.assertIn("GH_TOKEN: ${{ github.token }}",workflow.split("- name: Attest only",1)[0])

    def test_exact_main_attestation_runs_on_every_main_push(self):
        workflow=(ROOT/".github/workflows/a1-registered-release-data.yml").read_text()
        trigger=workflow.split("\n  push:\n",1)[1].split("\npermissions:",1)[0]
        self.assertIn("branches: [main]",trigger)
        self.assertNotIn("paths:",trigger)
        self.assertNotIn("paths-ignore:",trigger)
        self.assertIn("github.ref == 'refs/heads/main'",workflow)
        self.assertIn("mutation_authorized=false",workflow)

if __name__=="__main__":
    unittest.main()
