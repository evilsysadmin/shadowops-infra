from copy import deepcopy
from pathlib import Path
import stat
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from radar_atlas_private_config import PrivateConfig
from radar_atlas_release_pair import RADAR_CONFIG
from radar_atlas_activation import ActivationBlocked
from identity_staging_atlas_transition import STARADVS_CONFIG


class Fixture:
    def __init__(self):
        self.data = {STARADVS_CONFIG: {"environment":"staging","consumers":{"chronicles":"fixture"}}}
        self.writes = []
        self.metadata = {}
        self.adapter = PrivateConfig(self)
        self.changed = False

    def trusted_dir(self, path):
        if str(path) != "/etc/shadowops/identity-staging":
            raise AssertionError("Wrong directory")

    def lstat(self, path):
        key = str(path)
        if key not in self.data:
            raise FileNotFoundError
        values = dict(st_mode=stat.S_IFREG|0o400,st_uid=65532,st_gid=65532,
                      st_nlink=1,st_size=100,st_dev=1,st_ino=2,st_mtime_ns=3,st_ctime_ns=4)
        values.update(self.metadata)
        if self.changed:
            values["st_ino"] = 99
        return NS(**values)

    def load_private(self, path, owner):
        assert owner == 65532
        return deepcopy(self.data[str(path)])

    def _write_new(self, path, config, owner):
        assert owner == 65532
        key = str(path)
        if key in self.data:
            raise FileExistsError
        self.writes.append(key)
        self.data[key] = deepcopy(config)


class PrivateConfigTests(unittest.TestCase):
    def test_creation_only_and_idempotent(self):
        f=Fixture()
        old=deepcopy(f.data)
        candidate={"environment":"staging","consumers":{"chronicles":"fixture","cyberradar":"fixture2"}}
        with patch.object(Path,"lstat",lambda p:f.lstat(p)):
            f.adapter.stage(RADAR_CONFIG,candidate)
            f.adapter.stage(RADAR_CONFIG,candidate)
            self.assertEqual(f.adapter.load(RADAR_CONFIG),candidate)
            with self.assertRaises(ActivationBlocked):
                f.adapter.stage(RADAR_CONFIG,{"environment":"staging"})
            with self.assertRaises(ActivationBlocked):
                f.adapter.stage(STARADVS_CONFIG,candidate)
        self.assertEqual(f.writes,[RADAR_CONFIG])
        self.assertEqual(f.data[STARADVS_CONFIG],old[STARADVS_CONFIG])

    def test_reject_unsafe_metadata_and_foreign_paths(self):
        for attr,value in (("st_mode",stat.S_IFLNK|0o400),("st_mode",stat.S_IFREG|0o600),
                           ("st_uid",0),("st_gid",0),("st_nlink",2),("st_size",0)):
            f=Fixture()
            f.metadata[attr]=value
            with patch.object(Path,"lstat",lambda p:f.lstat(p)),self.assertRaises(ActivationBlocked):
                f.adapter.load(STARADVS_CONFIG)
            self.assertFalse(f.writes)
        with self.assertRaises(ActivationBlocked):
            Fixture().adapter.load("/tmp/untrusted")

    def test_changed_inode_and_production_fail_closed(self):
        f=Fixture()
        original=f.load_private
        def changed(path, owner):
            result=original(path,owner)
            f.changed=True
            return result
        f.load_private=changed
        with patch.object(Path,"lstat",lambda p:f.lstat(p)),self.assertRaisesRegex(ActivationBlocked,"changed"):
            f.adapter.load(STARADVS_CONFIG)
        f=Fixture()
        f.data[STARADVS_CONFIG]["environment"]="production"
        with patch.object(Path,"lstat",lambda p:f.lstat(p)),self.assertRaises(ActivationBlocked):
            f.adapter.load(STARADVS_CONFIG)


if __name__=="__main__":
    unittest.main()
