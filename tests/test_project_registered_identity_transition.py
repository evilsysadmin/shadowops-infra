"""Registered transition with real shared checkpoint and simulated host callbacks."""
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_onboarding as onboarding
import project_registered_identity_transition as transition
from identity_staging_atlas_activation import ActivationBlocked
from identity_staging_atlas_transition import AtlasTransitionBlocked
from test_radar_atlas_activation import Fixture
from test_identity_staging_atlas_release_pair import inspect, pair, NEW
from test_cyberradar_identity_custody import key


class RegisteredTransitionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "config/projects").mkdir(parents=True)
        (self.root / "config/identity").mkdir()
        proposal = onboarding.scaffold("example-game")
        identity = onboarding.load_json(onboarding.ROOT / "config/identity/platform-contract.json")
        identity["environments"]["staging"]["consumers"].append(proposal["identity_proposal"]["consumer"])
        (self.root / proposal["descriptor_path"]).write_text(json.dumps(proposal["descriptor"]))
        (self.root / "config/identity/platform-contract.json").write_text(json.dumps(identity))
        self.policy = transition.ReleasePolicy("example-game", root=self.root)

    def fixture(self, directory):
        f = Fixture(directory)
        f.candidate = {**f.previous, "config": self.policy.candidate_config}
        f.journal = self.policy.checkpoint(directory, expected_uid=os.getuid())
        f.vault["consumers"]["example-game"] = "soc1_" + key(6)
        return f

    def run_transition(self, f):
        # The fixed Compose validator has independent contract tests; exercise
        # the real journal, consumer derivation, engine and rollback here.
        with patch.object(self.policy, "validate_compose") as compose:
            result = self.policy.activate(
                f.previous, f.candidate, active=f.active, vault_service=f.vault,
                journal=f.journal, restore_ready=lambda:f.restore,
                custody_ready=lambda:f.vault_stable, image_admitted=lambda _:f.admitted,
                observe=lambda:f.current, public_sha=lambda:f.current["source_sha"],
                load_config=lambda p:deepcopy(f.configs[p]), stage_config=f.stage,
                compose_config=lambda _: {}, preflight=f.probe,
                callbacks_ready=f.ready, activate=f.activate)
            self.assertEqual(compose.call_count, 2)
            return result

    def test_registered_consumer_uses_existing_transition_and_journal(self):
        with tempfile.TemporaryDirectory() as directory:
            f = self.fixture(directory)
            result = self.run_transition(f)
            self.assertEqual(f.changes, [f.candidate])
            self.assertEqual(f.probes, [f.previous, f.candidate])
            self.assertEqual(result["consumer_count"], len(f.active["consumers"]) + 1)
            self.assertNotIn("cyberradar", f.configs[f.candidate["config"]]["consumers"])
            self.assertEqual(f.callbacks[-1]["example-game"],
                             "https://staging.example-game.shadowops.dpdns.org/?shadowops=central")
            self.assertFalse(f.journal.path.exists())

    def test_rollback_restores_existing_consumers_or_retains_journal(self):
        for rollback_bad in (False, True):
            with tempfile.TemporaryDirectory() as directory:
                f = self.fixture(directory)
                f.bad_candidate, f.bad_rollback = True, rollback_bad
                with self.assertRaises(AtlasTransitionBlocked):
                    self.run_transition(f)
                self.assertEqual(f.changes, [f.candidate, f.previous])
                self.assertEqual(set(f.callbacks[-1]), set(f.active["consumers"]))
                self.assertEqual(f.journal.path.exists(), rollback_bad)

    def test_preflight_restore_and_custody_fail_before_transition(self):
        for field, value in (("admitted",False), ("restore",False), ("bad_probe",True),
                             ("drift",True), ("vault_stable",False)):
            with tempfile.TemporaryDirectory() as directory:
                f = self.fixture(directory)
                setattr(f, field, value)
                with self.assertRaises(ActivationBlocked):
                    self.run_transition(f)
                self.assertEqual(f.changes, [])
                self.assertFalse(f.journal.path.exists())

    def test_pair_refuses_foreign_paths_and_conflicting_image_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            f = self.fixture(directory)
            self.policy.check_pair(f.previous, f.candidate)
            for path in ("/tmp/foreign.json", "/etc/shadowops/identity-staging/atlas-registered-other-service.json",
                         f.previous["config"]):
                with self.assertRaises(AtlasTransitionBlocked):
                    self.policy.check_pair(f.previous, {**f.candidate, "config": path})
            for change in ({"digest": NEW}, {"source_sha": "d"*40},
                           {"digest": NEW, "source_sha": "d"*40}):
                with self.assertRaises(AtlasTransitionBlocked):
                    self.policy.check_pair(f.previous, {**f.candidate, **change})
            with self.assertRaises(AtlasTransitionBlocked):
                self.policy.check_pair(f.candidate, f.previous)

    def test_registered_consumer_preserves_existing_pawn_action_and_image(self):
        with tempfile.TemporaryDirectory() as directory:
            f = self.fixture(directory)
            pawn = transition.predecessor.PAWN_CONFIG
            f.previous = pair(pawn)
            f.current = f.previous
            f.candidate = {**f.previous, "config": self.policy.candidate_config}
            f.active["consumers"]["pawn-action"] = "soc1_" + key(8)
            f.vault["consumers"]["pawn-action"] = f.active["consumers"]["pawn-action"]
            f.configs = {pawn: deepcopy(f.active)}
            self.assertEqual(self.policy.observe_release(inspect(pawn)), f.previous)
            result = self.run_transition(f)
            self.assertEqual(result["source_sha"], f.previous["source_sha"])
            self.assertEqual(result["digest"], f.previous["digest"])
            self.assertEqual(f.configs[f.candidate["config"]]["consumers"]["pawn-action"],
                             f.active["consumers"]["pawn-action"])
            self.assertIn("pawn-action", f.callbacks[-1])

    def test_second_registered_game_preserves_first_game_and_image(self):
        proposal = onboarding.scaffold("first-game")
        registry_path = self.root / "config/identity/platform-contract.json"
        identity = onboarding.load_json(registry_path)
        identity["environments"]["staging"]["consumers"].append(proposal["identity_proposal"]["consumer"])
        registry_path.write_text(json.dumps(identity))
        (self.root / proposal["descriptor_path"]).write_text(json.dumps(proposal["descriptor"]))
        self.policy = transition.ReleasePolicy("example-game", root=self.root)
        with tempfile.TemporaryDirectory() as directory:
            f = self.fixture(directory)
            path = str(transition.CONFIG_ROOT / "atlas-registered-first-game-service.json")
            f.previous = pair(path)
            f.current = f.previous
            f.candidate = {**f.previous, "config": self.policy.candidate_config}
            f.active["consumers"]["first-game"] = "soc1_" + key(8)
            f.vault["consumers"]["first-game"] = f.active["consumers"]["first-game"]
            f.configs = {path: deepcopy(f.active)}
            self.assertEqual(self.policy.observe_release(inspect(path)), f.previous)
            result = self.run_transition(f)
            self.assertEqual(result["source_sha"], f.previous["source_sha"])
            self.assertEqual(f.configs[f.candidate["config"]]["consumers"]["first-game"],
                             f.active["consumers"]["first-game"])
            self.assertIn("first-game", f.callbacks[-1])
            with patch.object(transition, "_validate_fixed_config") as validate:
                self.policy.validate_compose({}, f.previous)
                validate.assert_called_once_with({}, f.previous["digest"], path)
            for invalid in (path + ".bak", str(transition.CONFIG_ROOT / "atlas-registered-foreign-service.json")):
                with self.assertRaises(AtlasTransitionBlocked):
                    self.policy.check_pair({**f.previous, "config": invalid}, f.candidate)
            with self.assertRaises(AtlasTransitionBlocked):
                self.policy.check_pair(f.candidate, f.candidate)
            with self.assertRaises(AtlasTransitionBlocked):
                self.policy.check_pair(f.previous, {**f.candidate, "digest": NEW})

    def test_pending_journal_and_foreign_policy_refuse_before_activation(self):
        with tempfile.TemporaryDirectory() as directory:
            f = self.fixture(directory)
            other = transition.ReleasePolicy("example-game", root=self.root)
            with self.assertRaises(AtlasTransitionBlocked):
                other.activate(f.previous, f.candidate, journal=f.journal)
            f.journal.begin(f.previous, f.candidate)
            with self.assertRaisesRegex(ActivationBlocked, "Pending"):
                self.run_transition(f)
            self.assertTrue(f.journal.path.exists())
            self.assertEqual(f.changes, [])
            self.assertEqual(f.probes, [])

    def test_compose_policy_uses_exact_derived_config(self):
        with tempfile.TemporaryDirectory() as directory:
            f = self.fixture(directory)
            with patch.object(transition, "_validate_fixed_config") as validate:
                self.policy.validate_compose({}, f.candidate)
                validate.assert_called_once_with({}, f.candidate["digest"], self.policy.candidate_config)
            with self.assertRaises(AtlasTransitionBlocked):
                self.policy.validate_compose({}, {**f.candidate, "config": "/tmp/foreign"})


if __name__ == "__main__":
    unittest.main()
