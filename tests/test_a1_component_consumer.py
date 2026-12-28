"""Common A1 component receiver: network boundary, exact desired version,
durable immutable slots, process death, rollback and hostile drift."""
from pathlib import Path
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_component_package as p
import a1_component_consumer as c

SHA="a"*40
DATA=b"print('fixture A')\n"
OTHER=b"print('fixture B')\n"
BUNDLE=b"synthetic bundle"


def fixture(data,sha=SHA):
    raw=p.encode(sha,data)
    meta,_=p.decode(raw,sha)
    return meta,raw,BUNDLE,data


class ConsumerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=Path(self.temp.name)
        self.store=c.Store(self.path,os.geteuid())

    def tearDown(self):
        self.temp.cleanup()

    def install(self,data,**kwargs):
        with self.store.lock():
            return self.store.install(*fixture(data),**kwargs)

    def test_exact_desired_repo_head_and_fixed_paths(self):
        def get(url,limit,**kwargs):
            if url.endswith("/git/ref/heads/main"):
                return json.dumps({"ref":"refs/heads/main","object":{"type":"commit","sha":SHA}}).encode()
            self.assertEqual(url,"https://raw.githubusercontent.com/"+c.REPO+"/"+SHA+"/"+p.SOURCE)
            return DATA
        self.assertEqual(c.desired(p.COMPONENT,get),(SHA,p.digest(DATA)))
        with self.assertRaises(p.Blocked):
            c.desired("production",get)

    def test_only_exact_signed_release_candidate(self):
        old=fixture(OTHER,"b"*40)
        current=fixture(DATA)
        calls=[]
        def item(sha,raw):
            return {"tag_name":"a1-staging-components-"+sha,"target_commitish":sha,"draft":False,
                    "assets":[{"name":c.NAMES[0],"size":len(raw)},
                              {"name":c.NAMES[1],"size":len(BUNDLE)}]}
        def get(url,limit,**kwargs):
            calls.append(url)
            if "/releases?" in url:
                return json.dumps([item("b"*40,old[1]),item(SHA,current[1])]).encode()
            if "a1-staging-components-"+"b"*40 in url:
                self.assertTrue(url.endswith(c.NAMES[0]))
                return old[1]
            self.assertIn("a1-staging-components-"+SHA,url)
            return current[1] if url.endswith(c.NAMES[0]) else BUNDLE
        def verify(raw,bundle,sha):
            self.assertEqual((raw,bundle,sha),(current[1],BUNDLE,SHA))
            return True
        self.assertEqual(c.candidate(p.digest(DATA),get,verify),current)
        self.assertEqual(len(calls),4)
        with self.assertRaises(p.Blocked):
            c.candidate(p.digest(DATA),get,lambda *_:False)

    def test_idempotent_activation_and_rollback_hold(self):
        self.assertEqual(self.install(DATA),"activated")
        self.assertEqual(self.install(DATA),"already-current")
        self.assertEqual(self.install(OTHER),"activated")
        with self.store.lock():
            pointer=self.store.current()
            self.assertEqual(pointer["current"],p.digest(OTHER)[7:])
            self.assertEqual(pointer["previous"],p.digest(DATA)[7:])
            self.assertEqual(self.store.rollback(pointer["current"]),"rolled-back")
        with self.assertRaises(p.Blocked):
            self.install(OTHER)
        self.assertEqual(self.install(DATA),"already-current")

    @unittest.skipUnless(hasattr(os,"fork"),"requires native process fork")
    def test_sigkill_before_and_after_atomic_pointer(self):
        self.install(DATA)
        for checkpoint, expected in (("slot-durable",DATA),("pointer-durable",OTHER)):
            pid=os.fork()
            if pid==0:
                try:
                    self.install(OTHER,checkpoint=lambda stage:os.kill(os.getpid(),signal.SIGKILL)
                                 if stage==checkpoint else None)
                finally:
                    os._exit(5)
            _,status=os.waitpid(pid,0)
            self.assertTrue(os.WIFSIGNALED(status))
            self.assertEqual(os.WTERMSIG(status),signal.SIGKILL)
            self.assertEqual(self.store.current()["current"],p.digest(expected)[7:])
        self.assertEqual(self.install(OTHER),"already-current")

    def test_drift_blocks_and_never_switches_pointer(self):
        self.install(DATA)
        pointer=(self.path/"current.json").read_bytes()
        code=self.path/p.digest(DATA)[7:]/"source.py"
        code.chmod(0o600)
        code.write_bytes(b"foreign code")
        code.chmod(0o400)
        with self.assertRaises(p.Blocked):
            self.install(OTHER)
        self.assertEqual((self.path/"current.json").read_bytes(),pointer)
        self.assertFalse((self.path/p.digest(OTHER)[7:]).exists())

    def test_desired_change_before_activation_and_lock_contention(self):
        desired=iter([(SHA,p.digest(DATA)),("b"*40,p.digest(OTHER))])
        with self.assertRaises(p.Blocked):
            c.reconcile(self.store,p.COMPONENT,observe=lambda _:next(desired),
                        select=lambda _:fixture(DATA))
        self.assertIsNone(self.store.current())
        with self.store.lock():
            with self.assertRaises(BlockingIOError):
                with self.store.lock():
                    self.fail("unexpected parallel writer")

    def test_deploy_fixed_staging_route_and_exact_component(self):
        self.install(DATA)
        expected=p.digest(DATA)
        image="sha256:"+"a"*64
        vault="ocid1.vault.oc1.eu-frankfurt-1.example"
        calls=[]
        marker="CHRONICLES_API_OCI_STAGING_SMOKE_OK digest="+image
        def run(args,**kwargs):
            calls.append(args)
            return subprocess.CompletedProcess(args,0,marker+"\n","")
        self.assertEqual(c.deploy_staging(self.store,p.COMPONENT,expected,image,vault,
                         observe=lambda _:(SHA,expected),runner=run),marker)
        self.assertEqual(calls, [["/usr/bin/python3","-I",
            str(self.path/expected[7:]/"source.py"),"deploy",image,vault,"staging"]])
        for component, digest, candidate, v in (
            ("production",expected,image,vault),(p.COMPONENT,p.digest(OTHER),image,vault),
            (p.COMPONENT,expected,"latest",vault),(p.COMPONENT,expected,image,vault+";id")):
            with self.assertRaises(p.Blocked):
                c.deploy_staging(self.store,component,digest,candidate,v,
                                 observe=lambda _:(SHA,expected),runner=run)
        self.assertEqual(len(calls),1)
        message="CHRONICLES_API_OCI_DEPLOY_BLOCKED type=ReleaseError reason=A recent authenticated Atlas Identity staging backup is required"
        def fail(args,**kwargs):
            return subprocess.CompletedProcess(args,1,"",message+"\n")
        with self.assertRaises(c.DeploymentBlocked) as cm:
            c.deploy_staging(self.store,p.COMPONENT,expected,image,vault,
                             observe=lambda _:(SHA,expected),runner=fail)
        self.assertEqual(cm.exception.line,message)

    def test_deploy_reconciles_exact_package_without_waiting_for_timer(self):
        image="sha256:"+"a"*64
        vault="ocid1.vault.oc1.eu-frankfurt-1.example"
        self.install(DATA)
        expected=p.digest(OTHER)
        calls=[]
        marker="CHRONICLES_API_OCI_STAGING_SMOKE_OK digest="+image
        def select(wanted):
            self.assertEqual(wanted,expected)
            calls.append("verified-download")
            return fixture(OTHER)
        def run(args,**kwargs):
            self.assertEqual(self.store.current()["current"],expected[7:])
            calls.append("staging-deploy")
            return subprocess.CompletedProcess(args,0,marker+"\n","")
        self.assertEqual(c.deploy_staging(self.store,p.COMPONENT,expected,image,vault,
                            observe=lambda _:(SHA,expected),runner=run,select=select),marker)
        self.assertEqual(calls,["verified-download","staging-deploy"])
        def blocked(wanted):
            raise p.Blocked("desired-signed-package-unavailable")
        with self.assertRaises(p.Blocked):
            c.deploy_staging(self.store,p.COMPONENT,p.digest(DATA),image,vault,
                              observe=lambda _:(SHA,p.digest(DATA)),runner=run,select=blocked)
        self.assertEqual(calls,["verified-download","staging-deploy"])

    def test_unknown_pointer_and_symlink_are_not_replaced(self):
        self.install(DATA)
        pointer=self.path/"current.json"
        pointer.unlink()
        pointer.symlink_to("/dev/null")
        with self.assertRaises(p.Blocked):
            self.install(OTHER)
        self.assertTrue(pointer.is_symlink())


if __name__=="__main__":
    unittest.main()
