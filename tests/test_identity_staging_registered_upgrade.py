import importlib.util
from pathlib import Path
from contextlib import nullcontext
from types import SimpleNamespace
import unittest
import subprocess
import tempfile
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT / "scripts"))
P = ROOT / "host/identity-staging-registered-upgrade.py"
spec = importlib.util.spec_from_file_location("registered_upgrade", P)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

OLD="a"*40
NEW="b"*40
MAIN="c"*40
READER="d"*40
D1="sha256:"+"1"*64
D2="sha256:"+"2"*64
VAULT="ocid1.vault.oc1.eu-frankfurt-1."+"x"*20
PAIR=(OLD,D1,NEW,D2)
ARGS=["upgrade", *PAIR]

class UpgradeTests(unittest.TestCase):
    def test_exact_arguments_and_root_only(self):
        for args in (["activate",*PAIR],ARGS+["/bin/sh"],["upgrade",OLD,D1,OLD,D2],
                     ["upgrade",OLD,D1,NEW,D1],["upgrade","x;id",D1,NEW,D2],
                     ["upgrade",OLD,D1,NEW,D2+";id"],["upgrade","-n",D1,NEW,D2]):
            with self.assertRaises(mod.Blocked): mod.parse(args)
        with self.assertRaises(mod.Blocked): mod.execute(ARGS,uid=lambda:1000)
        self.assertEqual(mod.parse(ARGS),PAIR)

    def test_ancestry_and_compatibility_fence(self):
        calls=[]
        def git(*args):
            calls.append(args)
            return (MAIN if args[-1].endswith("^{commit}") else READER).encode() if args[0]=="rev-parse" else b""
        mod.admit_pair(PAIR,READER,("scripts/reader.py",),run_git=git)
        self.assertEqual(calls[0],("fetch","--no-tags","--no-recurse-submodules","--no-write-fetch-head",mod.REMOTE,"refs/heads/main:"+mod.MAIN_REF))
        self.assertIn(("merge-base","--is-ancestor",OLD,NEW),calls)
        self.assertIn(("merge-base","--is-ancestor",NEW,MAIN),calls)
        self.assertIn(("diff","--quiet",OLD,NEW,"--","scripts/reader.py"),calls)
        self.assertFalse(any(c[0] in ("checkout","reset","pull") for c in calls))

    def test_changed_reader_inputs_require_installed_candidate_compatibility(self):
        calls=[]
        def git(*args):
            calls.append(args)
            if args[:4]==("diff","--quiet",OLD,NEW):
                raise mod.Blocked("source-or-reader-compatibility-blocked")
            return (MAIN if args[-1].endswith("^{commit}") else READER).encode() if args[0]=="rev-parse" else b""
        mod.admit_pair(PAIR,READER,("scripts/reader.py",),run_git=git)
        self.assertIn(("diff","--quiet",READER,NEW,"--","scripts/reader.py"),calls)

    def test_real_git_commit_ancestry_and_reader_fence(self):
        with tempfile.TemporaryDirectory() as path:
            def git(*args):
                result=subprocess.run(["git","-C",path,*args],capture_output=True)
                if result.returncode: raise mod.Blocked("source-or-reader-compatibility-blocked")
                return result.stdout
            git("init","-q")
            git("config","user.name","Synthetic fixture")
            git("config","user.email","fixture@example.invalid")
            reader=Path(path)/"reader.py"
            reader.write_text("unchanged")
            git("add","reader.py");git("commit","-qm","old")
            old=git("rev-parse","HEAD").decode().strip()
            (Path(path)/"image.go").write_text("new")
            git("add","image.go");git("commit","-qm","new image")
            new=git("rev-parse","HEAD").decode().strip()
            git("update-ref",mod.MAIN_REF,new)
            git("checkout","-q","--detach",old)
            def remote(*args):
                return b"" if args[0]=="fetch" else git(*args)
            mod.admit_pair((old,D1,new,D2),old,("reader.py",),run_git=remote)
            with self.assertRaises(mod.Blocked):
                mod.admit_pair((new,D1,old,D2),old,("reader.py",),run_git=remote)
            git("checkout","-q","--detach",new)
            reader.write_text("incompatible")
            git("add","reader.py");git("commit","-qm","reader drift")
            drift=git("rev-parse","HEAD").decode().strip()
            git("checkout","-q","--detach",old)
            with self.assertRaises(mod.Blocked):
                mod.admit_pair((old,D1,drift,D2),old,("reader.py",),run_git=remote)
            git("update-ref",mod.MAIN_REF,drift)
            with self.assertRaises(mod.Blocked):
                mod.admit_pair((old,D1,drift,D2),old,("reader.py",),run_git=remote)

    def test_ancestry_or_reader_drift_blocks_before_upgrade(self):
        seen=[]
        def admit(*_): raise mod.Blocked("source-or-reader-compatibility-blocked")
        with self.assertRaises(mod.Blocked):
            mod.execute(ARGS,uid=lambda:0,lock=nullcontext,policy=lambda:({"source_sha":READER},VAULT,("fixed",)),
                        admit=admit,upgrade=lambda *_:seen.append(True))
        self.assertEqual(seen,[])

    def test_reader_recheck_blocks_changed_proof(self):
        values=iter([({"source_sha":READER},VAULT,("fixed",)),({"source_sha":MAIN},VAULT,("fixed",))])
        with self.assertRaisesRegex(mod.Blocked,"reader-checkout-changed"):
            mod.execute(ARGS,uid=lambda:0,lock=nullcontext,policy=lambda:next(values),admit=lambda *_:None,upgrade=lambda *_:self.fail("updated changed policy"))

    def test_active_mount_project_selects_exact_reviewed_owner(self):
        from project_registered_identity_transition import ReleasePolicy, INVITE_CONFIG, LIFECYCLE_ENABLED_CONFIG, LIFECYCLE_WRITER_CONFIG
        def observed(mount, sha=OLD, digest=D1):
            return lambda _policy: {"config":mount,"source_sha":sha,"digest":digest}
        for project in (mod.PROJECT,mod.CONSUMER_PROJECT,"universe-portal"):
            mount=ReleasePolicy(project,root=ROOT).candidate_config
            self.assertEqual(mod.active_mount_project(PAIR,root=ROOT,observe=observed(mount)),project)
        for mount in (INVITE_CONFIG,LIFECYCLE_ENABLED_CONFIG):
            self.assertEqual(mod.active_mount_project(PAIR,root=ROOT,observe=observed(mount)),mod.PROJECT)
        for mount in (LIFECYCLE_WRITER_CONFIG,"/tmp/untrusted.json",
                      "/etc/shadowops/identity-staging/atlas-registered-unknown-service.json",
                      "/etc/shadowops/identity-staging/atlas-registered-tactics-service.json/../atlas-registered-blackprotocol-service.json"):
            with self.assertRaisesRegex(mod.Blocked,"active-mount-unverified"):
                mod.active_mount_project(PAIR,root=ROOT,observe=observed(mount))
        with self.assertRaisesRegex(mod.Blocked,"active-release-changed"):
            mod.active_mount_project(PAIR,root=ROOT,observe=observed(INVITE_CONFIG,sha=NEW))

    def test_registered_upgrade_invokes_exact_selected_operator_once(self):
        calls=[]
        def run(args,**kw):
            calls.append(args)
            return SimpleNamespace(returncode=0,stdout=f"REGISTERED_IMAGE_UPGRADE_OK project={mod.CONSUMER_PROJECT} source_sha={NEW} digest={D2}\n",stderr="")
        outcome=mod.release(PAIR,VAULT,runner=run,select=lambda _:mod.CONSUMER_PROJECT)
        self.assertEqual(calls,[[mod.OPERATOR,"upgrade-registered-image",mod.CONSUMER_PROJECT,VAULT,*PAIR]])
        self.assertEqual(outcome,"REGISTERED_AUTO_UPGRADE_OK old_sha="+OLD+" source_sha="+NEW+" digest="+D2)
        def blocked(_):raise mod.Blocked("active-mount-unverified")
        with self.assertRaisesRegex(mod.Blocked,"active-mount-unverified"):
            mod.release(PAIR,VAULT,runner=run,select=blocked)
        self.assertEqual(len(calls),1)

    def test_fixed_release_and_safe_receipt(self):
        expected="REGISTERED_IMAGE_UPGRADE_OK project="+mod.PROJECT+" source_sha="+NEW+" digest="+D2
        def run(args,**kwargs):
            self.assertEqual(args,[mod.OPERATOR,"upgrade-registered-image",mod.PROJECT,VAULT,*PAIR])
            self.assertEqual(kwargs["env"],mod.ENV)
            return SimpleNamespace(returncode=0,stdout="IDENTITY_ATLAS_RESTORE_EVIDENCE reused\n"+expected+"\n",stderr="")
        outcome=mod.release(PAIR,VAULT,runner=run,select=lambda _:mod.PROJECT)
        self.assertEqual(outcome,"REGISTERED_AUTO_UPGRADE_OK old_sha="+OLD+" source_sha="+NEW+" digest="+D2)
        self.assertNotIn(VAULT,outcome)
        for stdout,stderr,code in ((expected+"\n", "sensitive-detail",0),("wrong", "",0),(expected,"",1)):
            with self.assertRaises(mod.Blocked):
                mod.release(PAIR,VAULT,runner=lambda *_a,**_k:SimpleNamespace(returncode=code,stdout=stdout,stderr=stderr),select=lambda _:mod.PROJECT)
        with self.assertRaisesRegex(mod.Blocked,"candidate-failed-rollback-verified"):
            mod.release(PAIR,VAULT,runner=lambda *_a,**_k:SimpleNamespace(returncode=1,stdout="",stderr="IDENTITY_ATLAS_RADAR_BLOCKED reason=candidate-failed-rollback-verified\n"),select=lambda _:mod.PROJECT)

    def test_consumer_exact_project_and_no_caller_vault(self):
        args=["inspect-consumer",mod.CONSUMER_PROJECT,MAIN,OLD,D1]
        self.assertEqual(mod.parse_consumer(args),tuple(args))
        for bad in (["activate-consumer",mod.PROJECT,MAIN,OLD,D1],args+[VAULT],
                    ["restore",*args[1:]],[*args[:-1],D1+";id"],
                    [*args[:2],"-n",OLD,D1]):
            with self.assertRaises(mod.Blocked): mod.parse_consumer(bad)
        with self.assertRaises(mod.Blocked): mod.execute_consumer(args,uid=lambda:1000)

    def test_consumer_needs_exact_latest_main_and_compatible_readers(self):
        calls=[]
        def git(*args):
            calls.append(args)
            if args[0]=="rev-parse":
                return (MAIN if args[-1].endswith("^{commit}") else READER).encode()
            return b""
        mod.admit_consumer(MAIN,READER,("config/projects/tactics-of-matthias.json",),run_git=git)
        self.assertIn(("merge-base","--is-ancestor",READER,MAIN),calls)
        diff=next(c for c in calls if c[0]=="diff")
        self.assertEqual(diff[:5],("diff","--quiet",READER,MAIN,"--"))
        self.assertIn(mod.SOURCE,diff)
        self.assertIn("config/projects/tactics-of-matthias.json",diff)
        self.assertFalse(any(c[0] in ("checkout","reset","pull") for c in calls))
        with self.assertRaises(mod.Blocked): mod.admit_consumer(NEW,READER,(),run_git=git)

    def test_consumer_inspect_activate_and_failure_never_replay(self):
        args=["inspect-consumer",mod.CONSUMER_PROJECT,MAIN,OLD,D1]
        proof={"source_sha":READER,"files":39}
        known=lambda:(proof,VAULT,("fixed",))
        calls=[]
        common=dict(uid=lambda:0,lock=nullcontext,policy=known,admit=lambda *a:calls.append("fence"))
        got=mod.execute_consumer(args,**common,probe=lambda *a:(False,False),
                                 activate=lambda *a:self.fail("read-only"))
        self.assertTrue(got.endswith("custody=absent active=false"))
        self.assertNotIn(VAULT,got)
        args[0]="activate-consumer"
        with self.assertRaisesRegex(mod.Blocked,"consumer-custody-absent"):
            mod.execute_consumer(args,**common,probe=lambda *a:(False,False),activate=lambda *a:self.fail("no custody"))
        states=iter([(True,False),(True,True)])
        got=mod.execute_consumer(args,**common,probe=lambda *a:next(states),
                                 activate=lambda *a:calls.append("activate"))
        self.assertTrue(got.endswith("custody=present active=true"))
        self.assertEqual(calls.count("activate"),1)
        with self.assertRaisesRegex(mod.Blocked,"consumer-activation-unverified-inspect"):
            mod.execute_consumer(args,**common,probe=lambda *a:(True,False),
                                 activate=lambda *a:calls.append("activate"))
        self.assertEqual(calls.count("activate"),2)

    def test_root_receipt_is_exact_and_provider_output_is_not_emitted(self):
        p=mod.CONSUMER_PROJECT
        proof={"source_sha":READER,"files":39}
        read=(f"REGISTERED_READERS_LOCAL_VERIFIED project={p} reader_sha={READER} files=39 "
              f"source_sha={OLD} digest={D1} custody=present active=false")
        activated=f"REGISTERED_RECONCILE_OK project={p} status=activated source_sha={OLD} digest={D1}"
        def fake(args,**kw):
            self.assertEqual(args[0],mod.OPERATOR)
            self.assertEqual(args[2:4],[p,VAULT])
            if args[1]=="verify-registered-readers":
                self.assertEqual(len(args),4)
                return SimpleNamespace(returncode=0,stdout=read+"\n",stderr="")
            self.assertEqual(args,[mod.OPERATOR,"reconcile-registered-exact",p,VAULT,OLD,D1])
            return SimpleNamespace(returncode=0,stdout=activated+"\n",stderr="")
        self.assertEqual(mod.consumer_probe(p,VAULT,proof,OLD,D1,runner=fake),(True,False))
        self.assertEqual(mod.consumer_activate(p,VAULT,OLD,D1,runner=fake),"activated")
        for bad in (read+"\nprivate-value",read.replace(OLD,NEW),read.replace("present","absent").replace("false","true")):
            with self.assertRaisesRegex(mod.Blocked,"consumer-reader-receipt-unverified"):
                mod.consumer_probe(p,VAULT,proof,OLD,D1,runner=lambda *a,**kw:SimpleNamespace(returncode=0,stdout=bad,stderr=""))

    def test_install_delegates_only_new_fixed_verb_not_generic_root_operator(self):
        sudoers=(P.parent/"identity-staging.sudoers").read_text()
        install=(P.parent/"install-identity-staging.sh").read_text()
        delegated=[line for line in sudoers.splitlines() if not line.startswith("#")]
        self.assertTrue(any("shadowops-identity-registered-upgrade upgrade *" in line for line in delegated))
        self.assertFalse(any("shadowops-identity-atlas-project" in line for line in delegated))
        self.assertIn('install -o root -g root -m 0755 "$repo/host/identity-staging-registered-upgrade.py"',install)
        self.assertIn('install -o root -g root -m 0700 "$repo/host/identity-atlas-staging-cyberradar.py"',install)

if __name__=="__main__": unittest.main()
