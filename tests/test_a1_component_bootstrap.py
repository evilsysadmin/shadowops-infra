"""Owner bootstrap installs only the common staging control timer, never a game."""
import configparser
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("component_bootstrap",ROOT/"host/install-a1-component-control.py")
bootstrap=importlib.util.module_from_spec(spec);spec.loader.exec_module(bootstrap)


class Fake:
    def trusted(self,path,mode=None,*,directory=False):
        assert path.exists() and not path.is_symlink()
        assert path.is_dir() if directory else path.is_file()
        if mode is not None:
            assert path.stat().st_mode & 0o777==mode

    def exists(self,path):
        return path.exists() or path.is_symlink()

    def sync_directory(self,path):
        assert path.is_dir()

    def build_library(self,path,files):
        path.mkdir(mode=0o755)
        for name,value in files.items():
            (path/name).write_bytes(value)
            (path/name).chmod(0o644)

    def same_library(self,path,files,check):
        check(path,0o755,directory=True)
        for name,value in files.items():
            self.same_file(path/name,value,0o644,check)

    def same_file(self,path,data,mode,check):
        check(path,mode)
        if path.read_bytes()!=data:
            raise bootstrap.Blocked("existing-policy-different")


class BootstrapTests(unittest.TestCase):
    def test_only_dedicated_unit_and_private_state_writes(self):
        service=configparser.ConfigParser(interpolation=None)
        service.read(ROOT/"host/a1-component-control.service")
        section=service["Service"]
        self.assertEqual(section["ExecStart"],"/usr/bin/python3 -I /usr/local/lib/shadowops/a1-component-control/a1_component_consumer.py reconcile")
        self.assertEqual(section["ReadWritePaths"],str(bootstrap.STATE)+" "+str(bootstrap.STATUS))
        self.assertEqual(section["NoNewPrivileges"],"true")
        self.assertEqual(section["CapabilityBoundingSet"],"")
        self.assertEqual(section["ProtectSystem"],"strict")
        self.assertNotIn("ExecStartPre",section)
        timer=configparser.ConfigParser()
        timer.read(ROOT/"host/a1-component-control.timer")
        self.assertEqual(timer["Timer"]["Unit"],bootstrap.SERVICE.name)

    def test_bootstrap_partial_idempotency_and_foreign_unit_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)/"status"
            helper=Fake()
            bootstrap.ensure_directory(directory,0o755,helper)
            bootstrap.ensure_directory(directory,0o755,helper)
            dest=directory/"unit.service"
            bootstrap.publish_file(dest,b"unit",helper)
            bootstrap.publish_file(dest,b"unit",helper)
            with self.assertRaises(bootstrap.Blocked):
                bootstrap.publish_file(dest,b"changed",helper)
            self.assertEqual(dest.read_bytes(),b"unit")

    def test_no_live_bootstrap_from_unsupported_owner_machine(self):
        with patch.object(bootstrap.os,"geteuid",return_value=1000):
            with self.assertRaises(bootstrap.Blocked):
                bootstrap.main(["a"*40])


if __name__=="__main__":
    unittest.main()
