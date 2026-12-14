"""Pawn Action uses the existing signed image and adds only its own proof."""
from copy import deepcopy
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from test_identity_staging_atlas_release_pair import inspect, pair, NEW
from test_cyberradar_identity_custody import RadarCustodyTests, key
from test_identity_staging_project_entrypoint import host, VAULT
from identity_staging_atlas_transition import AtlasTransitionBlocked
from identity_staging_atlas_consumer_config import ConsumerConfigBlocked
from identity_staging_atlas_bridgesquad_release import BRIDGESQUAD_CONFIG
from radar_atlas_private_config import PrivateConfig
import identity_staging_atlas_pawn_action_release as pawn
import radar_atlas_host_operator as op


class PawnActionReleaseTests(unittest.TestCase):
    def configs(self):
        active, vault = RadarCustodyTests().configs()
        for app, number in (("tactical", 6), ("bridgesquad", 7)):
            active["consumers"][app] = vault["consumers"][app] = "soc1_" + key(number)
        vault["consumers"]["pawn-action"] = "soc1_" + key(8)
        return active, vault

    def test_only_pawn_proof_is_added_without_dormant_radar(self):
        active, vault = self.configs()
        before = deepcopy((active, vault))
        expected = deepcopy(active)
        expected["consumers"]["pawn-action"] = vault["consumers"]["pawn-action"]
        self.assertEqual(pawn.candidate_config(active, vault), expected)
        self.assertNotIn("cyberradar", expected["consumers"])
        self.assertEqual((active, vault), before)

    def test_custody_drift_missing_proof_and_unknown_consumers_block(self):
        for mutation in (
            lambda v: v["consumers"].pop("pawn-action"),
            lambda v: v["consumers"].update(tactical="soc1_" + key(9)),
            lambda v: v["consumers"].update(unknown="soc1_" + key(9)),
            lambda v: v.update(environment="production"),
        ):
            active, vault = self.configs()
            mutation(vault)
            with self.assertRaises(ConsumerConfigBlocked):
                pawn.candidate_config(active, vault)

    def test_only_same_image_and_known_config_are_admitted(self):
        candidate = pair(pawn.PAWN_CONFIG)
        for config in pawn.PREDECESSORS:
            pawn.check_pair(pair(config), candidate)
            self.assertEqual(pawn.observe_release(inspect(config)), pair(config))
        self.assertEqual(pawn.observe_release(inspect(pawn.PAWN_CONFIG)), candidate)
        previous = pair(BRIDGESQUAD_CONFIG)
        for invalid in (pair(pawn.PAWN_CONFIG, NEW, "d"*40),
                        previous, pair("/tmp/untrusted")):
            with self.assertRaises(AtlasTransitionBlocked):
                pawn.check_pair(previous, invalid)
        with self.assertRaises(AtlasTransitionBlocked):
            pawn.check_pair(candidate, candidate)
        rows = inspect(pawn.PAWN_CONFIG)
        rows[0]["Mounts"][0]["RW"] = True
        with self.assertRaises(AtlasTransitionBlocked):
            pawn.observe_release(rows)

    def test_rollback_restores_predecessor_and_keeps_checkpoint_on_failure(self):
        previous, candidate = pair(BRIDGESQUAD_CONFIG), pair(pawn.PAWN_CONFIG)
        for rollback_ok in (True, False):
            with tempfile.TemporaryDirectory() as tmp:
                journal = pawn.PawnActionCheckpoint(tmp, expected_uid=os.getuid())
                transitions = []
                with self.assertRaises(AtlasTransitionBlocked):
                    pawn.guarded_release(previous, candidate, journal=journal,
                                         activate=transitions.append,
                                         verify=lambda item: rollback_ok and item == previous)
                self.assertEqual(transitions, [candidate, previous])
                self.assertEqual(journal.path.exists(), not rollback_ok)

    def test_root_entrypoint_requires_same_image_and_fixed_candidate(self):
        previous = pair(BRIDGESQUAD_CONFIG)
        args = ["deploy-project", "pawn-action", VAULT, "bridgesquad",
                previous["source_sha"], previous["digest"],
                previous["source_sha"], previous["digest"]]
        project, _, old, candidate = host.parse_project(args)
        self.assertEqual(project, "pawn-action")
        self.assertEqual(old, previous)
        self.assertEqual(candidate, pair(pawn.PAWN_CONFIG))
        with self.assertRaises(ValueError):
            host.parse_project([*args[:-1], "sha256:" + "f"*64])
        load = Mock()
        with self.assertRaises(ValueError):
            host.execute_project(args, uid=lambda:1000, load=load)
        load.assert_not_called()

    def test_shared_adapter_selects_only_pawn_policy(self):
        previous, candidate = pair(BRIDGESQUAD_CONFIG), pair(pawn.PAWN_CONFIG)
        helpers = dict(prepare=Mock(), release_helper=Mock(), preflight=Mock(),
                       backup=Mock(), vault_service=Mock())
        with patch.object(op, "_update") as update:
            op.update_project("pawn-action", previous, candidate, **helpers)
            kw = update.call_args.kwargs
            self.assertIs(kw["pair_policy"], pawn.check_pair)
            self.assertIs(kw["checkpoint"], pawn.PawnActionCheckpoint)
            self.assertTrue(kw["include_pawn_action"])
            self.assertEqual(kw["custody_factory"](helpers["prepare"]).candidate_source,
                             pawn.PAWN_CONFIG)
            self.assertTrue(kw["observation_factory"](Mock()).include_pawn_action)
        with self.assertRaises(op.ActivationBlocked):
            PrivateConfig(Mock()).stage(pawn.PAWN_CONFIG, {"environment":"staging"})
        with patch.object(op, "update_project") as update, patch.object(op, "service_config",
                return_value={"consumers":{"pawn-action":"fixture"}}):
            op.update_project_from_vault("pawn-action", previous, candidate,
                                        vault=VAULT, local_reader=Mock())
            self.assertIn("pawn-action", update.call_args.kwargs["vault_service"]()["consumers"])


if __name__ == "__main__":
    unittest.main()
