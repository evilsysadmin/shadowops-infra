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
        self.engine.cli=Mock(return_value=b"1 0 0:1 / / ro - overlay overlay rw\n2 1 0:2 / /tmp rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n3 1 0:3 / /data/db rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n4 1 0:4 / /data/configdb rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n")
        self.row={"HostConfig":{"NetworkMode":"none","ReadonlyRootfs":True,"Privileged":False},"NetworkSettings":{},"State":{"Running":True,"Pid":42},"Mounts":[]}
    def test_exact_isolated_tmpfs(self):
        self.engine.isolate(self.row,"fixture")
        self.engine.limits.assert_called_once_with(42,1000)
    def test_deny_network_port_bind_or_root_write(self):
        for field,value in (("NetworkMode","host"),("PortBindings",{"27017/tcp":[{"HostPort":"27017"}]}),("Binds",["/:/host"]),("ReadonlyRootfs",False),("Privileged",True)):
            with self.subTest(field=field):
                row={**self.row,"HostConfig":{**self.row["HostConfig"],field:value}}
                with self.assertRaises(pkg.Blocked):self.engine.isolate(row,"fixture")
        self.engine.cli.assert_not_called()
    def test_deny_unexpected_mount_or_disk(self):
        row={**self.row,"Mounts":[{"Type":"volume","Destination":"/data/db"}]}
        with self.assertRaises(pkg.Blocked):self.engine.isolate(row,"fixture")
        self.engine.cli.return_value=self.engine.cli.return_value.replace(b"/data/db rw,nosuid,nodev,noexec - tmpfs",b"/data/db rw,nosuid,nodev,noexec - ext4")
        with self.assertRaises(pkg.Blocked):self.engine.isolate(self.row,"fixture")

if __name__=="__main__":unittest.main()
