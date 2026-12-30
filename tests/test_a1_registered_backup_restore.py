"""Reject unsafe isolated-engine observations before sending any BSON."""
from pathlib import Path
from unittest.mock import Mock
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import a1_registered_backup_restore as restore
import a1_component_package as pkg

class Isolation(unittest.TestCase):
    def setUp(self):
        self.engine=restore.Restorer(1000,1000,"/home/runner",limits=Mock())
        self.mounts=b"1 0 0:1 / / ro - overlay overlay rw\n2 1 0:2 / /tmp rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n3 1 0:3 / /data/db rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n4 1 0:4 / /data/configdb rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n"
        self.engine.cli=Mock(side_effect=lambda *args: b"Inter-| Receive | Transmit\n face |bytes| bytes\n lo: 0 0\n" if args[-1]=="/proc/net/dev" else self.mounts)
        self.row={"HostConfig":{"NetworkMode":"none","ReadonlyRootfs":True,"Privileged":False},"NetworkSettings":{},"State":{"Running":True,"Pid":42},"Mounts":[]}
    def test_fixed_cache_seed_only_when_missing_and_before_isolated_run(self):
        engine=restore.Restorer(1000,1000,"/home/runner")
        engine.verify_engine=Mock()
        engine.image_state=Mock(return_value="absent")
        engine.cached_image=Mock(return_value="a"*64)
        engine.cli=Mock()
        self.assertEqual(engine.prepare_image(free=lambda _:3*1024**3),"a"*64)
        engine.cli.assert_called_once_with("pull","--platform=linux/arm64",restore.IMAGE,timeout=300)
        engine.cli.reset_mock()
        engine.image_state.return_value="cached"
        self.assertEqual(engine.prepare_image(free=Mock(side_effect=AssertionError("no need to check download space"))),"a"*64)
        engine.cli.assert_not_called()
        engine.image_state.return_value="absent"
        with self.assertRaises(pkg.Blocked):engine.prepare_image(free=lambda _:1024**3)
        engine.cli.assert_not_called()
        engine.image_state.side_effect=pkg.Blocked("unknown")
        with self.assertRaises(pkg.Blocked):engine.prepare_image(free=lambda _:3*1024**3)
        engine.cli.assert_not_called()

    def test_exact_isolated_tmpfs(self):
        self.engine.isolate(self.row,"fixture")
        self.engine.limits.assert_called_once_with(42,1000)
    def test_deny_network_port_bind_or_root_write(self):
        for field,value in (("NetworkMode","host"),("PortBindings",{"27017/tcp":[{"HostPort":"27017"}]}),("Binds",["/:/host"]),("ReadonlyRootfs",False),("Privileged",True)):
            with self.subTest(field=field):
                row={**self.row,"HostConfig":{**self.row["HostConfig"],field:value}}
                with self.assertRaises(pkg.Blocked):self.engine.isolate(row,"fixture")
        self.engine.cli.assert_not_called()
    def test_inert_none_record_but_not_network_attachment(self):
        self.row["NetworkSettings"]={"Networks":{"none":{"IPAddress":"","Gateway":""}}}
        self.engine.isolate(self.row,"fixture")
        self.row["NetworkSettings"]["Networks"]["none"]["IPAddress"]="10.0.0.1"
        with self.assertRaises(pkg.Blocked):self.engine.isolate(self.row,"fixture")
        self.row["NetworkSettings"]={"Networks":{"bridge":{}}}
        with self.assertRaises(pkg.Blocked):self.engine.isolate(self.row,"fixture")
    def test_deny_unexpected_mount_or_disk(self):
        row={**self.row,"Mounts":[{"Type":"volume","Destination":"/data/db"}]}
        with self.assertRaises(pkg.Blocked):self.engine.isolate(row,"fixture")
        self.mounts=self.mounts.replace(b"/data/db rw,nosuid,nodev,noexec - tmpfs",b"/data/db rw,nosuid,nodev,noexec - ext4")
        with self.assertRaises(pkg.Blocked):self.engine.isolate(self.row,"fixture")

if __name__=="__main__":unittest.main()
