"""Finite host and provenance gates; no real user manager or Docker invoked."""
import json
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT / "scripts"))
import a1_runtime_rootless_pilot as m

class RootlessPilot(unittest.TestCase):
    def test_require_exact_v2_resource_caps(self):
        unit = "shadowops-a1-rootless-"+"a"*20+".service"
        relative = "user.slice/example/"+unit
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            cgroup = base / relative
            cgroup.mkdir(parents=True)
            for name,value in (("memory.max",str(m.MAX_MEMORY)),("pids.max","128"),("cpu.max","50000 100000")):
                (cgroup/name).write_text(value)
            self.assertEqual(m.limits("0::/"+relative,unit,base),cgroup)
            for name,value in (("memory.max","max"),("pids.max","129"),("cpu.max","100000 100000")):
                original=(cgroup/name).read_text()
                (cgroup/name).write_text(value)
                with self.assertRaises(m.Blocked):m.limits("0::/"+relative,unit,base)
                (cgroup/name).write_text(original)
            for bad in ("0::/system.slice/docker.service","0::/../"+unit,"1:cpu:/"+relative):
                with self.assertRaises(m.Blocked):m.limits(bad,unit,base)

    def test_attestation_exact_signed_source_and_subject(self):
        cert={"sourceRepositoryIdentifier":"1421049151","sourceRepositoryOwnerIdentifier":"12677236"}
        subject={"name":m.IMAGE,"digest":{"sha256":m.DIGESTS["a"][7:]}}
        record={"verificationResult":{"signature":{"certificate":cert},"statement":{"predicateType":"https://slsa.dev/provenance/v1","subject":[subject]}}}
        with patch.object(m,"trusted_executable",return_value="/usr/bin/gh"),patch.object(m,"run_cmd") as run:
            run.return_value=SimpleNamespace(returncode=0,stdout=json.dumps([record]))
            m.verify_attestation("a",{})
            args=run.call_args.args[0]
            self.assertIn("oci://"+m.IMAGE+"@"+m.DIGESTS["a"],args)
            self.assertIn(m.SOURCE,args);self.assertIn(m.SIGNER,args)
            cert["sourceRepositoryIdentifier"]="1"
            run.return_value=SimpleNamespace(returncode=0,stdout=json.dumps([record]))
            with self.assertRaises(m.Blocked):m.verify_attestation("a",{})
            cert["sourceRepositoryIdentifier"]="1421049151"
            subject["digest"]["sha256"]="f"*64
            run.return_value=SimpleNamespace(returncode=0,stdout=json.dumps([record]))
            with self.assertRaises(m.Blocked):m.verify_attestation("a",{})

    def test_no_ambient_credential_or_privileged_socket(self):
        root=pathlib.Path("/tmp/shadowops-a1-rootless-test")
        e=m.clean_env(root)
        for key in ("DOCKER_HOST","GH_TOKEN","GITHUB_TOKEN","SSH_AUTH_SOCK","OCI_PRIVATE_KEY","DBUS_SESSION_BUS_ADDRESS"):
            self.assertNotIn(key,e)
        self.assertEqual(e["HOME"],str(root));self.assertEqual(e["XDG_RUNTIME_DIR"],str(root/"run"))
        body=(ROOT/"scripts/a1_runtime_rootless_pilot.py").read_text()
        self.assertNotIn("/var/run/docker.sock",body)
        self.assertNotIn("systemctl enable",body)
        self.assertNotIn("sudo ",body.lower().replace("no sudo ",""))
        self.assertIn('"--property=MemoryMax=1G"',body)
        self.assertIn('"--property=CPUQuota=50%"',body)
        self.assertIn('"--property=TasksMax=128"',body)
        self.assertIn('"--property=RuntimeMaxSec=240s"',body)
        self.assertIn('"--property=KillMode=control-group"',body)

    def test_child_failure_only_emits_finite_reason(self):
        marker="A1_ROOTLESS_PILOT_BLOCKED reason="
        self.assertEqual(m.child_failure("noise\n"+marker+"cgroup-limits-unverified"),"cgroup-limits-unverified")
        self.assertEqual(m.child_failure(marker+"unknown-sensitive-value"),"isolated-pilot-blocked")
        self.assertEqual(m.child_failure(marker+"required-tool-missing\n"+marker+"unclassified"),"isolated-pilot-blocked")

    def test_outer_refuses_x86_without_starting_any_process(self):
        with patch.object(m.os,"uname",return_value=SimpleNamespace(machine="x86_64")),patch.object(m,"run_cmd") as run:
            with self.assertRaises(m.Blocked):m.outer()
            run.assert_not_called()

if __name__=="__main__":
    unittest.main()
