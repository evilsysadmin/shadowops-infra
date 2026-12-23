"""Offline Bridge Squad admission and rollback contracts."""
from copy import deepcopy
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from test_identity_staging_atlas_release_pair import inspect, pair, OLD, NEW
from test_cyberradar_identity_custody import RadarCustodyTests, key
from identity_staging_atlas_transition import AtlasTransitionBlocked, TACTICAL_CONFIG
from identity_staging_atlas_release_pair import live_release, ReleaseCheckpoint
from radar_atlas_release_pair import RADAR_CONFIG, observe_release as radar_observe
from identity_staging_atlas_consumer_config import ConsumerConfigBlocked
from identity_staging_atlas_policy import AtlasPolicyError
import identity_staging_atlas_bridgesquad_release as bridge


class BridgeSquadReleaseTests(unittest.TestCase):
    def test_only_bridge_proof_is_added_without_mutating_custody(self):
        active, vault = RadarCustodyTests().configs()
        active["consumers"]["tactical"] = "soc1_" + key(6)
        vault["consumers"]["tactical"] = "soc1_" + key(6)
        vault["consumers"]["bridgesquad"] = "soc1_" + key(7)
        before = deepcopy((active, vault))
        expected = deepcopy(active)
        expected["consumers"]["bridgesquad"] = "soc1_" + key(7)
        self.assertEqual(bridge.candidate_config(active, vault), expected)
        self.assertNotIn("cyberradar", expected["consumers"])
        self.assertEqual((active, vault), before)

    def test_drift_and_production_are_rejected(self):
        for mutation in (
            lambda a, v: v["consumers"].update(tactical="soc1_" + key(8)),
            lambda a, v: v["consumers"].update(unknown="soc1_" + key(8)),
            lambda a, v: v["consumers"].update(bridgesquad="soc1_" + key(6)),
            lambda a, v: v.update(environment="production"),
            lambda a, v: v["consumers"].pop("bridgesquad"),
        ):
            active, vault = RadarCustodyTests().configs()
            active["consumers"]["tactical"] = "soc1_" + key(6)
            vault["consumers"]["tactical"] = "soc1_" + key(6)
            vault["consumers"]["bridgesquad"] = "soc1_" + key(7)
            mutation(active, vault)
            with self.assertRaises(ConsumerConfigBlocked):
                bridge.candidate_config(active, vault)

    def test_observation_accepts_only_reviewed_mounts(self):
        for config in bridge.PREDECESSORS | {bridge.BRIDGESQUAD_CONFIG}:
            self.assertEqual(bridge.observe_release(inspect(config)), pair(config))
        for observer in (live_release, radar_observe):
            with self.assertRaises(AtlasTransitionBlocked):
                observer(inspect(bridge.BRIDGESQUAD_CONFIG))
        rows = inspect(bridge.BRIDGESQUAD_CONFIG)
        rows[0]["Mounts"][0]["RW"] = True
        with self.assertRaises(AtlasTransitionBlocked):
            bridge.observe_release(rows)
        with self.assertRaises(AtlasTransitionBlocked):
            bridge.observe_release(inspect("/tmp/foreign"))

    def test_rollback_restores_each_reviewed_predecessor(self):
        candidate = pair(bridge.BRIDGESQUAD_CONFIG, NEW, "d" * 40)
        for config in bridge.PREDECESSORS:
            previous = pair(config)
            with tempfile.TemporaryDirectory() as tmp:
                journal = bridge.BridgeSquadCheckpoint(tmp, expected_uid=os.getuid())
                transitions = []
                with self.assertRaisesRegex(AtlasTransitionBlocked, "previous release verified"):
                    bridge.guarded_release(previous, candidate, journal=journal,
                                           activate=transitions.append,
                                           verify=lambda release: release == previous)
                self.assertEqual(transitions, [candidate, previous])
                self.assertFalse(journal.path.exists())

    def test_unverified_rollback_retains_shared_checkpoint(self):
        previous, candidate = pair(RADAR_CONFIG), pair(bridge.BRIDGESQUAD_CONFIG)
        with tempfile.TemporaryDirectory() as tmp:
            journal = bridge.BridgeSquadCheckpoint(tmp, expected_uid=os.getuid())
            with self.assertRaisesRegex(AtlasTransitionBlocked, "checkpoint retained"):
                bridge.guarded_release(previous, candidate, journal=journal,
                                       activate=lambda _: None, verify=lambda _: False)
            self.assertTrue(journal.path.exists())
            with self.assertRaises(AtlasTransitionBlocked):
                ReleaseCheckpoint(tmp, expected_uid=os.getuid()).clear(previous, candidate)
            journal.clear(previous, candidate)
            self.assertFalse(journal.path.exists())

    def test_only_fixed_candidate_and_consistent_image_identity(self):
        previous = pair(TACTICAL_CONFIG)
        candidate = pair(bridge.BRIDGESQUAD_CONFIG)
        bridge.check_pair(previous, candidate)
        for invalid in (previous, pair("/tmp/foreign"), pair(bridge.BRIDGESQUAD_CONFIG, OLD, "d" * 40)):
            with self.assertRaises(AtlasTransitionBlocked):
                bridge.check_pair(previous, invalid)
        with self.assertRaises(AtlasTransitionBlocked):
            bridge.check_pair(candidate, candidate)
        with self.assertRaises(AtlasPolicyError):
            bridge.validate_compose({}, candidate)


if __name__ == "__main__":
    unittest.main()
