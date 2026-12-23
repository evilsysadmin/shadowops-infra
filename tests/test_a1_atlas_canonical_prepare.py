"""Offline tests for creation-only canonical candidate preparation."""
from copy import deepcopy
from pathlib import Path
import tempfile
import sys
import unittest
from types import SimpleNamespace
import json

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import a1_atlas_canonical_prepare as prepare


def fixture():
    uri = "mongodb+srv://{}:synthetic@fixture.mongodb.net/shadowops_identity_staging?tls=true&authSource=admin"
    return dict(environment="staging", mongo_privilege_mode="database-scoped",
                mongo_ca_pem="", mongo_uri=uri.format("runtime"),
                admin_inventory_mongo_uri=uri.format("inventory"),
                consumers={"chronicles": "soc1_" + "A" * 43})


class PrepareTests(unittest.TestCase):
    def setUp(self):
        self.manifest = prepare.doctor.decode(prepare.plan.MANIFEST.read_bytes())
        self.active = Path(prepare.inventory.ROOT + "atlas-bridgesquad-service.json")
        self.row = dict(binding="atlas-bridgesquad-checkpoint",
                        image="ghcr.io/evilsysadmin/shadowops-identity@sha256:" + "a"*64,
                        revision="b"*40)
        self.files = {self.active: fixture()}
        self.writes = []
        self.registered = frozenset({"chronicles"})

    def load(self, path):
        if path not in self.files:
            raise FileNotFoundError()
        return deepcopy(self.files[path])

    def create(self, path, value):
        if path in self.files:
            raise FileExistsError()
        self.writes.append(path)
        self.files[path] = deepcopy(value)

    def stage(self, **overrides):
        args = dict(observe=lambda: (self.row, "a"*64, 2345, "start"),
                    prove_mount=lambda: {**self.row, "mounted_inode_matches_host": True},
                    load=self.load, inactive=lambda _: None, create=self.create)
        return prepare.stage(self.manifest, self.registered, **{**args, **overrides})

    def test_create_once_then_noop(self):
        self.assertEqual(self.stage()["status"], "candidate-created")
        self.assertEqual(self.stage()["status"], "candidate-equivalent")
        self.assertEqual(self.writes, [prepare.TARGET])
        self.assertEqual(self.files[self.active], self.files[prepare.TARGET])
        report = self.stage()
        self.assertFalse(report["apply_admitted"])
        self.assertFalse(report["activation_performed"])
        self.assertNotIn("synthetic", json.dumps(report))

    def test_conflict_never_overwritten(self):
        self.files[prepare.TARGET] = {**fixture(), "different": True}
        with self.assertRaisesRegex(prepare.PrepareBlocked, "candidate-conflict"):
            self.stage()
        self.assertEqual(self.writes, [])

    def test_unproven_mount_never_writes(self):
        with self.assertRaisesRegex(prepare.PrepareBlocked, "active-mount-not-proven"):
            self.stage(prove_mount=lambda: {**self.row, "mounted_inode_matches_host": False})
        self.assertEqual(self.writes, [])

    def test_canonical_mounted_noop(self):
        self.row["binding"] = "atlas-canonical-path"
        self.files[prepare.TARGET] = fixture()
        self.assertEqual(self.stage(inactive=lambda _: self.fail("unexpected scan"))["status"],
                         "canonical-already-mounted")
        self.assertEqual(self.writes, [])

    def test_process_change_blocks(self):
        observations = iter([(self.row, "a"*64, 2345, "start"),
                             (self.row, "a"*64, 2346, "start2")])
        with self.assertRaisesRegex(prepare.PrepareBlocked, "active-mount-not-proven"):
            self.stage(observe=lambda: next(observations))
        self.assertEqual(self.writes, [])

    def test_pending_journal_blocks_even_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            prepare.pending_clear(state)
            (state / "atlas-deploy-pending.json").symlink_to(state / "absent")
            with self.assertRaisesRegex(prepare.PrepareBlocked, "pending-transition"):
                prepare.pending_clear(state)

    def test_ancestor_bind_blocks_before_file_creation(self):
        def runner(args, **kw):
            out = "a"*64 + "\n" if "ps" in args else json.dumps(
                [{"Type": "bind", "Source": str(prepare.ROOT)}]) + "\n"
            return SimpleNamespace(returncode=0, stdout=out)
        with self.assertRaisesRegex(prepare.PrepareBlocked, "candidate-exposed-by-bind"):
            prepare.inactive_candidate(prepare.TARGET, runner)

    def test_postcondition_failure_does_not_delete_candidate(self):
        calls = 0
        def inactive(_):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise prepare.PrepareBlocked("candidate-exposed-by-bind")
        with self.assertRaises(prepare.PrepareBlocked):
            self.stage(inactive=inactive)
        self.assertEqual(self.writes, [prepare.TARGET])
        self.assertIn(prepare.TARGET, self.files)


if __name__ == "__main__":
    unittest.main()
