"""Offline tests for live mount identity comparison."""
from pathlib import Path
import stat
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import a1_atlas_mounted_inode as mount


class MountedInodeTests(unittest.TestCase):
    def setUp(self):
        self.row = ({"binding": "atlas-bridgesquad-checkpoint"}, "a" * 64, 2345, "start")
        self.info = (1, 2, 100, 0o100400, 65532, 65532, 1, 2)

    def audit(self, **overrides):
        args = dict(observe_fn=lambda: self.row, start_fn=lambda _: "123",
                    host_fn=lambda _: self.info, mounted_fn=lambda _: self.info)
        return mount.audit(**{**args, **overrides})

    def test_same_inode_is_not_process_config_proof(self):
        result = self.audit()
        self.assertTrue(result["mounted_inode_matches_host"])
        for flag in ("mounted_file_contents_verified", "process_loaded_config_verified", "apply_admitted"):
            self.assertFalse(result[flag])
        self.assertNotIn("pid", result)

    def test_stale_inode_blocks_even_if_size_and_mode_match(self):
        result = self.audit(mounted_fn=lambda _: (1, 99, *self.info[2:]))
        self.assertEqual(result["status"], "mounted-inode-mismatch")
        self.assertFalse(result["mounted_inode_matches_host"])

    def test_pid_reuse_and_file_changes_block(self):
        for key, values in (("start_fn", ["123", "124"]),
                            ("host_fn", [self.info, (1, 99, *self.info[2:])]),
                            ("observe_fn", [self.row, (*self.row[:2], 2346, "start")])):
            it = iter(values)
            with self.subTest(key=key), self.assertRaises(mount.MountBlocked):
                self.audit(**{key: lambda *args: next(it)})

    def test_local_policy_does_not_inspect_files(self):
        self.row = ({"binding": "local-policy-path"}, *self.row[1:])
        with self.assertRaises(mount.MountBlocked):
            self.audit(host_fn=lambda _: self.fail("unexpected file access"))

    def test_metadata_rejects_symlink_and_unsafe_permissions(self):
        base = dict(st_dev=1, st_ino=2, st_size=100, st_uid=65532, st_gid=65532,
                    st_mode=stat.S_IFREG | 0o400, st_mtime_ns=1, st_ctime_ns=2)
        self.assertEqual(mount.metadata(Path("/synthetic"), stat_fn=lambda _: SimpleNamespace(**base)), self.info)
        for change in ({"st_mode": stat.S_IFLNK | 0o400}, {"st_mode": stat.S_IFREG | 0o644},
                       {"st_uid": 0}, {"st_size": 0}):
            with self.assertRaises(mount.MountBlocked):
                mount.metadata(Path("/synthetic"), stat_fn=lambda _: SimpleNamespace(**{**base, **change}))

    def test_proc_stat_handles_parentheses(self):
        fields = ["S"] + ["0"] * 18 + ["12345"]
        with patch.object(Path, "read_text", return_value="2345 (some ) process) " + " ".join(fields)):
            self.assertEqual(mount.process_start(2345), "12345")

    def test_observe_pins_local_docker_and_selects_metadata(self):
        import json
        calls = []
        row = dict(id="a"*64, project=mount.inventory.PROJECT, service="identity", running=True,
                   image="ghcr.io/evilsysadmin/shadowops-identity@sha256:" + "b"*64,
                   revision="c"*40, pid=2345, started="start",
                   mounts=[dict(Type="bind", RW=False, Destination=mount.inventory.TARGET,
                                Source=mount.inventory.ROOT + "atlas-service.json")])
        def runner(args, **kw):
            calls.append(args)
            return SimpleNamespace(returncode=0, stdout=row["id"]+"\n" if "ps" in args else json.dumps(row))
        self.assertEqual(mount.observe(runner)[2], 2345)
        for args in calls:
            self.assertEqual(args[:3], ["docker", "--host", "unix:///var/run/docker.sock"])
        self.assertNotIn(".Config.Env", mount.FORMAT)


if __name__ == "__main__":
    unittest.main()
