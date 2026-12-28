import os
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import patch, Mock

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_runtime_podman_pilot as m


class PodmanPilot(unittest.TestCase):
    def test_public_fixtures_are_exact_digest_bound(self):
        directory=ROOT/"tests/fixtures/a1-runtime-attestation"
        for variant in ("a","b"):
            manifest,bundle=m.verified_public_files(variant,directory)
            self.assertEqual(manifest.name,variant+"-manifest.json")
            self.assertEqual(bundle.name,variant+"-bundle.json")
        with self.assertRaises(m.Blocked):
            m.verified_public_files("latest",directory)
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            (directory/"a-manifest.json").write_text("wrong")
            with self.assertRaises(m.Blocked):
                m.verified_public_files("a",directory)

    def test_digest_normalization_strict(self):
        self.assertEqual(m.image_id("a"*64), "sha256:"+"a"*64)
        self.assertEqual(m.image_id("sha256:"+"b"*64), "sha256:"+"b"*64)
        for bad in ("latest", "a"*63, "../image", "sha256:"+"x"*64):
            with self.assertRaises(m.Blocked):
                m.image_id(bad)

    def test_container_limits_exact_dedicated_cgroup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            proc=root/"proc"/"1234"
            proc.mkdir(parents=True)
            rel="user.slice/user-1234.slice/user@1234.service/libpod-abc.scope"
            cg=root/"cgroup"/rel
            cg.mkdir(parents=True)
            (proc/"cgroup").write_text("0::/"+rel+"\n")
            for name,value in (("memory.max","134217728"),("pids.max","32"),("cpu.max","25000 100000")):
                (cg/name).write_text(value)
            m.verify_container_cgroup(1234,1234,root/"cgroup",root/"proc")
            for name,value in (("memory.max","max"),("pids.max","33"),("cpu.max","26000 100000")):
                previous=(cg/name).read_text()
                (cg/name).write_text(value)
                with self.assertRaises(m.Blocked):
                    m.verify_container_cgroup(1234,1234,root/"cgroup",root/"proc")
                (cg/name).write_text(previous)
            with self.assertRaises(m.Blocked):
                m.verify_container_cgroup(1234,1235,root/"cgroup",root/"proc")

    def test_private_cli_no_daemon_socket(self):
        root=Path("/var/lib/shadowops-a1-runtime/pilot-"+"a"*20)
        with patch.object(m,"private_root",return_value=root), patch.object(m,"pilot_env",return_value={"HOME":str(root)}), \
                patch.object(m,"trusted",return_value="/usr/bin/podman"), patch.object(m,"run_cmd") as run:
            lab=m.PodmanLab(root,1001)
            run.return_value=__import__("subprocess").CompletedProcess([],0,"","")
            lab.docker("run","--detach","--network=none","sha256:"+"b"*64)
            argv,env=run.call_args.args[:2]
            self.assertEqual(argv[0],"/usr/bin/podman")
            self.assertIn("--remote=false",argv)
            self.assertIn("--storage-driver=vfs",argv)
            self.assertIn("--cgroup-manager=systemd",argv)
            self.assertIn("--read-only-tmpfs=false",argv)
            self.assertIn("--network=none",argv)
            self.assertEqual(argv[-1],"b"*64)
            self.assertNotIn("docker.sock"," ".join(argv))
            self.assertNotIn("podman.sock"," ".join(argv))
            self.assertEqual(env,{"HOME":str(root)})

    def test_short_runroot_even_with_long_numeric_uid(self):
        root=Path("/var/lib/shadowops-a1-runtime/pilot-"+"a"*20)
        runtime=m.runtime_root(root,4294967294)
        self.assertEqual(runtime.parent,Path("/run/user/4294967294"))
        self.assertLessEqual(len(os.fsencode(runtime/"run")),50)
        with self.assertRaises(m.Blocked):
            m.runtime_root(Path("/var/lib/shadowops-a1-runtime/pilot-"+"x"*20),1001)

    def test_wrong_root_refused(self):
        with self.assertRaises(m.Blocked):
            m.private_root(Path("/tmp"),1001)

    def test_cleanup_after_resource_refusal_uses_exact_container(self):
        lab=object.__new__(m.PodmanLab)
        state=("a"*64,"sha256:"+"b"*64,True)
        lab.observe=Mock(side_effect=[state,None])
        lab.docker=Mock()
        lab.stop()
        lab.observe.assert_called_with(check_limits=False)
        lab.docker.assert_any_call("stop","--time=3",state[0])
        lab.docker.assert_any_call("rm",state[0])

if __name__=="__main__":
    unittest.main()
