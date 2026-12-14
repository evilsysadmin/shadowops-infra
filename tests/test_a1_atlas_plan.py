"""Offline synthetic coverage of the proposed canonical binding plan."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import a1_atlas_plan as planner


def fixture():
    uri = "mongodb+srv://{}:synthetic@fixture.mongodb.net/shadowops_identity_staging?tls=true&authSource=admin"
    return {
        "environment": "staging", "mongo_privilege_mode": "database-scoped",
        "mongo_ca_pem": "", "mongo_uri": uri.format("runtime"),
        "admin_inventory_mongo_uri": uri.format("inventory"),
        "consumers": {"chronicles": "soc1_" + "A" * 43, "bridgesquad": "soc1_" + "B" * 43},
        "other_setting": True,
    }


class AtlasPlanTests(unittest.TestCase):
    def setUp(self):
        self.manifest = planner.doctor.decode(planner.MANIFEST.read_bytes())
        self.active = Path(planner.inventory.ROOT + "atlas-bridgesquad-service.json")
        self.target = Path(planner.inventory.CANONICAL)
        self.files = {self.active: fixture()}
        self.row = {"binding": "atlas-bridgesquad-checkpoint",
                    "image": "ghcr.io/evilsysadmin/shadowops-identity@sha256:" + "a" * 64,
                    "revision": "b" * 40}
        self.registered = frozenset({"chronicles", "bridgesquad"})

    def load(self, path):
        if path not in self.files:
            raise FileNotFoundError()
        return deepcopy(self.files[path])

    def plan(self):
        return planner.plan(self.manifest, self.registered, lambda: self.row, self.load)

    def test_absent_candidate_is_a_proposal_not_apply(self):
        report = self.plan()
        self.assertEqual(report["status"], "candidate-absent")
        self.assertEqual(report["configured_audiences"], ["bridgesquad", "chronicles"])
        self.assertEqual(report, self.plan())
        self.assertFalse(report["apply_admitted"])
        self.assertFalse(report["canonical_migration_verified"])
        self.assertNotIn("synthetic", json.dumps(report))
        self.assertNotIn("mongodb.net", json.dumps(report))
        self.assertNotIn("soc1_", json.dumps(report))
        self.assertNotIn(self.target, self.files)

    def test_equivalent_candidate_does_not_authorize_apply(self):
        self.files[self.target] = deepcopy(self.files[self.active])
        report = self.plan()
        self.assertEqual(report["status"], "candidate-equivalent")
        self.assertTrue(report["candidate_contents_match"])
        self.assertFalse(report["apply_admitted"])

    def test_consumer_loss_or_other_change_is_conflict(self):
        for key, value in (("consumers", {"chronicles": "soc1_" + "A" * 43}),
                           ("mongo_uri", "different"), ("other_setting", 1)):
            with self.subTest(key=key):
                self.files[self.target] = {**self.files[self.active], key: value}
                report = self.plan()
                self.assertEqual(report["status"], "candidate-conflict")
                self.assertFalse(report["candidate_contents_match"])

    def test_observed_canonical_is_not_proof_of_convergence(self):
        self.files[self.target] = self.files.pop(self.active)
        self.row["binding"] = "atlas-canonical-path"
        report = self.plan()
        self.assertEqual(report["status"], "canonical-path-observed")
        self.assertFalse(report["canonical_migration_verified"])
        self.assertFalse(report["mounted_file_contents_verified"])

    def test_manifest_cannot_enable_apply_or_production(self):
        for patch in ({"apply_enabled": True}, {"environment": "production"},
                      {"canonical_config": "/other"}, {"schema_version": True}):
            with self.subTest(patch=patch):
                with self.assertRaises(planner.PlanBlocked):
                    planner.desired({**self.manifest, **patch})

    def test_local_binding_blocks_before_read(self):
        self.row["binding"] = "local-policy-path"
        with self.assertRaisesRegex(planner.PlanBlocked, "atlas-binding-not-observed"):
            planner.plan(self.manifest, self.registered, lambda: self.row,
                         lambda _: self.fail("unexpected file access"))

    def test_race_blocks(self):
        calls = 0
        def changing(path):
            nonlocal calls
            if path == self.active:
                calls += 1
                return {**fixture(), "other_setting": calls == 1}
            raise FileNotFoundError()
        with self.assertRaisesRegex(planner.PlanBlocked, "active-file-changed"):
            planner.plan(self.manifest, self.registered, lambda: self.row, changing)


if __name__ == "__main__":
    unittest.main()
