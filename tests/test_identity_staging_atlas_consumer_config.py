"""Generic candidate tests use synthetic canonical proofs; no provider I/O."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from identity_staging_atlas_consumer_config import candidate_config, ConsumerConfigBlocked
from test_cyberradar_identity_custody import RadarCustodyTests, key
from project_onboarding import load_json, ROOT


def registered():
    contract = load_json(ROOT / "config/identity/platform-contract.json")
    return {entry["audience"] for entry in contract["environments"]["staging"]["consumers"]}


class ConsumerConfigTests(unittest.TestCase):
    def test_tactical_activation_does_not_activate_dormant_radar(self):
        active, vault = RadarCustodyTests().configs()
        vault["consumers"]["tactical"] = "soc1_" + key(6)
        original = deepcopy((active, vault))
        result = candidate_config(active, vault, audience="tactical",
                                  registered=registered(), allow_dormant=True)
        self.assertEqual(set(result["consumers"]), set(active["consumers"]) | {"tactical"})
        self.assertNotIn("cyberradar", result["consumers"])
        self.assertEqual((active, vault), original)
        result["consumers"]["chronicles"] = "changed"
        self.assertEqual((active, vault), original)

    def test_multiple_registered_consumers_use_same_derivation(self):
        for audience in ("tactical", "cyberradar", "football"):
            active, vault = RadarCustodyTests().configs()
            vault["consumers"][audience] = "soc1_" + key(6)
            result = candidate_config(active, vault, audience=audience,
                                      registered=registered(), allow_dormant=True)
            self.assertEqual(set(result["consumers"]), set(active["consumers"]) | {audience})

    def test_dormant_support_is_explicit_and_never_ignores_drift(self):
        active, vault = RadarCustodyTests().configs()
        vault["consumers"]["tactical"] = "soc1_" + key(6)
        with self.assertRaises(ConsumerConfigBlocked):
            candidate_config(active, vault, audience="tactical", registered=registered())
        for mutate in (
            lambda a,v:v["consumers"].update(unknown="soc1_"+key(7)),
            lambda a,v:v["consumers"].update(chronicles="soc1_"+key(7)),
            lambda a,v:v["consumers"].update(tactical="soc1_"+key(5)),
            lambda a,v:v["consumers"].update(tactical="soc1_"+key(1)),
            lambda a,v:v["consumers"].pop("tactical"),
            lambda a,v:v.update(signing_seed=key(7)),
            lambda a,v:a.update(environment="production"),
        ):
            a,v = deepcopy((active,vault))
            mutate(a,v)
            with self.assertRaises(ConsumerConfigBlocked):
                candidate_config(a, v, audience="tactical", registered=registered(), allow_dormant=True)

    def test_unregistered_audience_rejected(self):
        active, vault = RadarCustodyTests().configs()
        with self.assertRaises(ConsumerConfigBlocked):
            candidate_config(active, vault, audience="unknown", registered=registered(), allow_dormant=True)
