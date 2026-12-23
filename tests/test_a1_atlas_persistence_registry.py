"""Offline tests for the staging persistence registry."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import a1_atlas_persistence_registry as registry


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.data = registry.doctor.decode(registry.REGISTRY.read_bytes())
        self.contract = registry.doctor.decode(registry.doctor.CONTRACT.read_bytes())
        self.binding = registry.doctor.decode(registry.binding.MANIFEST.read_bytes())

    def validate(self):
        return registry.validate(self.data, self.contract, self.binding)

    def test_committed_registry_covers_all_registered_products(self):
        result = self.validate()
        self.assertEqual(len(result["products"]), len(registry.doctor.registered_audiences(self.contract)))
        self.assertFalse(result["live_ownership_verified"])
        self.assertEqual(self.data["products"]["universe-portal"], {"mode": "none-requested"})
        self.assertEqual(self.data["products"]["tactics"], {"mode": "unclassified"})
        self.assertFalse(result["apply_admitted"])

    def test_unclassified_is_not_none_requested(self):
        self.data["products"]["snooker"] = {"mode": "none-requested"}
        result = self.validate()
        self.assertEqual(result["product_counts"]["none-requested"], 2)
        self.assertGreater(result["product_counts"]["unclassified"], 0)

    def test_proposed_dedicated_atlas_is_not_live(self):
        self.data["products"]["tactical"] = {
            "mode": "dedicated-atlas-proposed", "database": "shadowops_tactical_staging",
            "runtime_secret_name": "tactical-staging-atlas-runtime",
            "backup_secret_name": "tactical-staging-atlas-backup"}
        result = self.validate()
        self.assertEqual(result["product_counts"]["dedicated-atlas-proposed"], 1)
        self.assertFalse(result["apply_admitted"])

    def test_cross_environment_or_shared_identity_credentials_blocked(self):
        for db, secret in (("shadowops_identity_staging", "tactical-staging-atlas-runtime"),
                           ("shadowops_tactical_production", "tactical-staging-atlas-runtime"),
                           ("shadowops_tactical_staging", "identity-staging-atlas-custody")):
            self.data["products"]["tactical"] = {
                "mode": "dedicated-atlas-proposed", "database": db,
                "runtime_secret_name": secret, "backup_secret_name": "tactical-staging-atlas-backup"}
            with self.assertRaises(registry.RegistryBlocked):
                self.validate()

    def test_missing_extra_products_and_secret_fields_blocked(self):
        base = deepcopy(self.data)
        for change in (lambda d: d["products"].pop("tactical"),
                       lambda d: d["products"].update({"unknown": {"mode": "unclassified"}}),
                       lambda d: d["products"]["tactical"].update({"uri": "synthetic-secret"}),
                       lambda d: d.update({"apply_enabled": True}),
                       lambda d: d.update({"environment": "production"})):
            self.data = deepcopy(base)
            change(self.data)
            with self.assertRaises(registry.RegistryBlocked):
                self.validate()


if __name__ == "__main__":
    unittest.main()
