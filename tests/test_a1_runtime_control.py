import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import Mock, patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_runtime_control_command as command
import a1_runtime_shadow as shadow
import oci_host_probe as probe
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

control=load("control","host/a1-runtime-control.py")
installer=load("installer","host/install-a1-runtime-control.py")

SOURCE="a"*40
DIGEST="sha256:"+"b"*64
CONTRACT="sha256:"+"c"*64
POLICY=("d"*40,"sha256:"+"e"*64)
FIRST={"schema_version":1,"project":control.PROJECT,"environment":"staging",
       "infra_sha":"f"*40,"source_sha":SOURCE,"digest":DIGEST,"api_ready":True,
       "tunnel_running":True,"publication_verified":False}
RESULT={"schema":1,"project":control.PROJECT,"environment":"staging","source_sha":SOURCE,
        "digest":DIGEST,"contract_digest":CONTRACT,"runtime_projection":"matched","ready":True,
        "publisher":"legacy-registered-backend","provenance":"not-verified","custody":"not-verified",
        "authenticated_gameplay":"not-verified","mutation_authorized":False,"writes":0}


def check(path,mode=None,*,directory=False):
    # Test private directory does not require the test process to be uid 0.
    if path.is_symlink() or (directory and not path.is_dir()) or (not directory and not path.is_file()):
        raise control.Blocked("test-unsafe-path")
    if mode is not None and path.stat().st_mode&0o777!=mode:
        raise control.Blocked("test-unsafe-mode")


class ControlTests(unittest.TestCase):
    def test_exact_operation_no_args_or_generic_privilege(self):
        self.assertEqual(control.parse(["observe-registered",control.PROJECT]),control.PROJECT)
        for args in ([],["observe-registered","tactical-shadowops"],["observe-registered","production"],
                     ["observe-registered",control.PROJECT,"anything"],["update",control.PROJECT],
                     ["exec","id"]):
            with self.assertRaises(control.Blocked):control.parse(args)
        rule=(ROOT/"host/a1-runtime-control.sudoers").read_text().splitlines()[-1]
        self.assertEqual(rule,"ocarun ALL=(root) NOPASSWD: /usr/local/sbin/shadowops-runtime-control observe-registered tactics-of-matthias")

    def test_first_receipt_refuses_other_env_project_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"first-release.json"
            def write(data):
                path.write_text(json.dumps(data));path.chmod(0o600)
            write(FIRST)
            self.assertEqual(control.first_receipt(path,check=check),FIRST)
            for changed in ({"environment":"production"},{"project":"tactical-shadowops"},
                            {"source_sha":"latest"},{"digest":"tag"},{"api_ready":False},{"secret":"no"}):
                write({**FIRST,**changed})
                with self.assertRaises(control.Blocked):control.first_receipt(path,check=check)
            path.unlink()
            target=Path(tmp)/"target";target.write_text(json.dumps(FIRST));target.chmod(0o600)
            path.symlink_to(target)
            with self.assertRaises(control.Blocked):control.first_receipt(path,check=check)

    def test_observer_binds_current_root_receipt_and_policy_not_caller(self):
        observer=Mock(return_value=RESULT)
        out=control.observe(POLICY,receipt=lambda:FIRST,observer=observer,
                            contract=lambda _:CONTRACT,policy=lambda:POLICY)
        observer.assert_called_once_with(SOURCE,DIGEST,CONTRACT,root=control.LIB)
        self.assertEqual(out["policy_digest"],POLICY[1])
        self.assertEqual(out["first_release_infra_sha"],FIRST["infra_sha"])
        self.assertFalse(out["mutation_authorized"])
        for bad in ({**RESULT,"writes":1},{**RESULT,"credentials":"do-not-return"}):
            with self.assertRaises(control.Blocked):
                control.observe(POLICY,receipt=lambda:FIRST,observer=lambda *a,**k:bad,
                                contract=lambda _:CONTRACT,policy=lambda:POLICY)
        with self.assertRaises(control.Blocked):
            control.observe(POLICY,receipt=Mock(side_effect=[FIRST,{**FIRST,"source_sha":"1"*40}]),
                            observer=observer,contract=lambda _:CONTRACT,policy=lambda:POLICY)
        with self.assertRaises(control.Blocked):
            control.observe(POLICY,receipt=lambda:FIRST,observer=observer,
                            contract=lambda _:CONTRACT,policy=lambda:("1"*40,POLICY[1]))

    def test_exact_manifest_before_import_and_fingerprint_excludes_release_sha(self):
        wrapper=(ROOT/"host/a1-runtime-control.py").read_bytes()
        files={name:(ROOT/name).read_bytes() for name in control.FILES}
        with tempfile.TemporaryDirectory() as tmp:
            lib=Path(tmp)/"lib";entry=Path(tmp)/"entry";sudoers=Path(tmp)/"sudoers"
            rule=(ROOT/"host/a1-runtime-control.sudoers").read_bytes()
            self.assertEqual(installer.install((lib,entry,sudoers),SOURCE,wrapper,rule,files,
                                               check=check,valid_rule=lambda _:True),"installed")
            report=control.verify_policy(lib,entry,check=check)
            self.assertEqual(report,(SOURCE,control.fingerprint(installer.manifest(SOURCE,wrapper,files),shadow.contract_digest(ROOT))))
            self.assertEqual(report[1],control.fingerprint(installer.manifest("1"*40,wrapper,files),shadow.contract_digest(ROOT)))
            self.assertEqual(installer.install((lib,entry,sudoers),SOURCE,wrapper,rule,files,
                                               check=check,valid_rule=lambda _:True),"already-installed")
            # Unrelated catalog changes do not force a new root bootstrap;
            # exact installed bytes are still checked separately.
            manifest=installer.manifest(SOURCE,wrapper,files)
            contract=shadow.contract_digest(ROOT)
            manifest["files"]["config/projects/pawn-action.json"]="f"*64
            self.assertEqual(control.fingerprint(manifest,contract),report[1])
            self.assertNotEqual(control.fingerprint(manifest,DIGEST),report[1])
            manifest["files"]["scripts/a1_runtime_shadow.py"]="f"*64
            self.assertNotEqual(control.fingerprint(manifest,contract),report[1])
            # Refuse unknown or tampered executable before import.
            extra=lib/"scripts/extra.py";extra.write_text("bad");extra.chmod(0o644)
            with self.assertRaises(control.Blocked):control.verify_policy(lib,entry,check=check)
            extra.unlink()
            target=lib/"scripts/a1_runtime_shadow.py";target.write_text("changed")
            with self.assertRaises(control.Blocked):control.verify_policy(lib,entry,check=check)
            with self.assertRaises(installer.Blocked):
                installer.install((lib,entry,sudoers),SOURCE,wrapper,rule,files,check=check,valid_rule=lambda _:True)
            self.assertEqual(sudoers.read_bytes(),rule)

    def test_cloud_classifies_only_exact_current_policy_and_predecessor(self):
        desired=shadow.desired(ROOT)
        payload={**RESULT,"source_sha":desired["source_sha"],"digest":desired["image_digest"],
                 "contract_digest":shadow.contract_digest(ROOT),"policy_sha":POLICY[0],
                 "policy_digest":command.expected_policy(ROOT),"first_release_infra_sha":FIRST["infra_sha"]}
        marker=command.PREFIX+json.dumps(payload,separators=(",",":"))
        canonical,passed=command.classify(marker,"SUCCEEDED",0,root=ROOT)
        self.assertTrue(passed)
        self.assertEqual(json.loads(canonical[len(command.PREFIX):]),payload)
        for changes in ({"source_sha":SOURCE},{"policy_digest":DIGEST},{"digest":DIGEST},
                        {"writes":False},{"custody":"verified"},{"extra":"sensitive"}):
            with self.assertRaises(ValueError):
                command.classify(command.PREFIX+json.dumps({**payload,**changes}),"SUCCEEDED",0,root=ROOT)
        for state,code in (("FAILED",0),("SUCCEEDED",False),("SUCCEEDED",None)):
            with self.assertRaises(ValueError):command.classify(marker,state,code,root=ROOT)
        self.assertEqual(command.classify(command.BLOCKED,"FAILED",1),(command.BLOCKED,False))
        probe.assert_command_safe(command.CONTROL_COMMAND)
        self.assertIn("'/usr/bin/sudo','-n','--',str(entry),'observe-registered','tactics-of-matthias'",command.CONTROL_COMMAND)
        with self.assertRaises(Exception):probe.assert_command_safe(command.CONTROL_COMMAND.replace("observe-registered","exec"))

    def test_interrupted_install_never_grants_until_verified(self):
        wrapper=b"wrapper";rule=b"rule";files={"scripts/a.py":b"code"}
        with tempfile.TemporaryDirectory() as tmp:
            paths=tuple(Path(tmp)/p for p in ("library","entry","sudoers"))
            with self.assertRaises(installer.Blocked):
                installer.install(paths,SOURCE,wrapper,rule,files,check=check,
                                  valid_rule=lambda _:True,verify=lambda:False)
            self.assertFalse(paths[2].exists())
            with self.assertRaises(installer.Blocked):
                installer.install(paths,SOURCE,wrapper,rule,files,check=check,
                                  valid_rule=lambda _:True,verify=lambda:True,scope=lambda:False)
            self.assertFalse(paths[2].exists())
            self.assertEqual(installer.install(paths,SOURCE,wrapper,rule,files,check=check,
                                               valid_rule=lambda _:True,verify=lambda:True),"installed")
            self.assertEqual(paths[2].read_bytes(),rule)


if __name__=="__main__":unittest.main()
