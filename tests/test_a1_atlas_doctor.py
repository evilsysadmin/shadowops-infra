"""Synthetic tests only; never use real credentials or connect to a DB."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import a1_atlas_doctor as doctor


def fixture():
    uri = "mongodb+srv://{}:synthetic@fixture.mongodb.net/shadowops_identity_staging?tls=true&authSource=admin"
    return {
        "environment": "staging",
        "mongo_privilege_mode": "database-scoped",
        "mongo_ca_pem": "",
        "mongo_uri": uri.format("runtime"),
        "admin_inventory_mongo_uri": uri.format("inventory"),
        "consumers": {"chronicles": "soc1_" + "A" * 43},
    }


REGISTERED = frozenset({"chronicles", "bridgesquad"})


class AtlasDoctorTests(unittest.TestCase):
    def test_contract_derived_from_repository(self):
        registered = doctor.registered_audiences(doctor.decode(doctor.CONTRACT.read_bytes()))
        self.assertIn("chronicles", registered)
        self.assertIn("bridgesquad", registered)

    def test_report_contains_no_credentials(self):
        report = doctor.audit_config(fixture(), REGISTERED)
        self.assertEqual(report["configured_audiences"], ["chronicles"])
        self.assertTrue(report["distinct_configured_principals"])
        self.assertFalse(report["atlas_permissions_verified"])
        self.assertFalse(report["database_binding_verified"])
        self.assertFalse(report["consumer_readiness_verified"])
        encoded = json.dumps(report)
        for private in ("synthetic", "fixture.mongodb.net", "soc1_", "mongodb+srv"):
            self.assertNotIn(private, encoded)

    def test_environment_database_and_isolation(self):
        base = fixture()
        cases = [
            {"environment": "production"},
            {"mongo_privilege_mode": "local"},
            {"mongo_ca_pem": "unexpected"},
            {"mongo_uri": base["mongo_uri"].replace("_staging", "_production")},
            {"admin_inventory_mongo_uri": base["mongo_uri"]},
            {"admin_inventory_mongo_uri": base["admin_inventory_mongo_uri"].replace("fixture.", "other.")},
            {"mongo_uri": base["mongo_uri"].replace("tls=true", "tls=false")},
            {"consumers": {"unknown": "soc1_" + "A" * 43}},
            {"consumers": {"chronicles": "soc1_" + "A" * 43,
                           "bridgesquad": "soc1_" + "A" * 43}},
        ]
        for change in cases:
            with self.subTest(keys=list(change)):
                with self.assertRaises(doctor.DoctorBlocked):
                    doctor.audit_config({**base, **change}, REGISTERED)

    def test_duplicate_keys_blocked(self):
        with self.assertRaisesRegex(doctor.DoctorBlocked, "^invalid-json$"):
            doctor.decode(b'{"private":"not-printed","private":2}')

    def test_local_or_changing_binding_blocks(self):
        row = {"binding": "local-policy-path"}
        with self.assertRaises(doctor.DoctorBlocked):
            doctor.diagnose(lambda: row, lambda _: self.fail("unexpected read"), REGISTERED)
        observations = iter([{"binding": "atlas-bridgesquad-checkpoint"},
                             {"binding": "atlas-base-path"}])
        with self.assertRaisesRegex(doctor.DoctorBlocked, "binding-changed"):
            doctor.diagnose(lambda: next(observations), lambda _: fixture(), REGISTERED)

    def test_stable_path_is_not_live_bytes_or_apply_proof(self):
        row = {"binding": "atlas-bridgesquad-checkpoint"}
        result = doctor.diagnose(lambda: row, lambda _: fixture(), REGISTERED)
        self.assertTrue(result["host_config_policy_verified"])
        self.assertFalse(result["mounted_file_contents_verified"])
        self.assertFalse(result["canonical_migration_verified"])
        self.assertFalse(result["apply_admitted"])


if __name__ == "__main__":
    unittest.main()
