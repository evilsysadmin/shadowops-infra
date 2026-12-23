"""Exercise the same transition engine with a second registered consumer."""
from copy import deepcopy
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from identity_staging_atlas_activation import activate_consumer, ActivationBlocked
from identity_staging_atlas_consumer_config import candidate_config
from identity_staging_atlas_release_pair import (
    check_tactical_pair, guarded_tactical_release, TacticalReleaseCheckpoint,
)
from identity_staging_atlas_transition import TACTICAL_CONFIG, AtlasTransitionBlocked
from test_radar_atlas_activation import Fixture
from test_cyberradar_identity_custody import key
from test_identity_staging_atlas_release_pair import pair, NEW
from project_onboarding import ROOT, load_json


class CommonActivationTests(unittest.TestCase):
    def run_tactical(self, f):
        contract = load_json(ROOT / "config/identity/platform-contract.json")
        origins = {c["audience"]: c["origin"] for c in contract["environments"]["staging"]["consumers"]}
        def derive(active, vault):
            return candidate_config(active, vault, audience="tactical",
                                    registered=set(origins), allow_dormant=True)
        def callbacks(config):
            return {app: origins[app] + "/?shadowops=central" for app in config["consumers"]}
        return activate_consumer(
            f.previous, f.candidate, active=f.active, vault_service=f.vault,
            journal=f.journal, check_pair=check_tactical_pair, candidate_config=derive,
            callbacks_for=callbacks, validate_compose=lambda config,item: None,
            guarded_release=guarded_tactical_release,
            restore_ready=lambda:f.restore, custody_ready=lambda:f.vault_stable,
            image_admitted=lambda _:f.admitted, observe=lambda:f.current,
            public_sha=lambda:f.current["source_sha"],
            load_config=lambda p:deepcopy(f.configs[p]), stage_config=f.stage,
            compose_config=lambda _: {}, preflight=f.probe,
            callbacks_ready=f.ready, activate=f.activate)

    def fixture(self, directory):
        f = Fixture(directory)
        f.candidate = pair(TACTICAL_CONFIG, NEW, "d"*40)
        f.journal = TacticalReleaseCheckpoint(directory, expected_uid=os.getuid())
        f.vault["consumers"]["tactical"] = "soc1_" + key(6)
        return f

    def test_tactical_uses_common_engine_without_activating_radar(self):
        with tempfile.TemporaryDirectory() as directory:
            f = self.fixture(directory)
            result = self.run_tactical(f)
            self.assertEqual(f.changes, [f.candidate])
            self.assertEqual(f.probes, [f.previous, f.candidate])
            self.assertEqual(set(f.callbacks[-1]), set(f.active["consumers"]) | {"tactical"})
            self.assertEqual(f.callbacks[-1]["tactical"],
                             "https://staging.tactical.shadowops.dpdns.org/?shadowops=central")
            self.assertNotIn("cyberradar", f.configs[f.candidate["config"]]["consumers"])
            self.assertEqual(result["consumer_count"], len(f.active["consumers"]) + 1)
            self.assertFalse(f.journal.path.exists())

    def test_failed_candidate_restores_previous_or_retains_checkpoint(self):
        for rollback_bad in (False, True):
            with tempfile.TemporaryDirectory() as directory:
                f = self.fixture(directory)
                f.bad_candidate = True
                f.bad_rollback = rollback_bad
                with self.assertRaises(AtlasTransitionBlocked):
                    self.run_tactical(f)
                self.assertEqual(f.changes, [f.candidate, f.previous])
                self.assertEqual(set(f.callbacks[-1]), set(f.active["consumers"]))
                self.assertEqual(f.journal.path.exists(), rollback_bad)

    def test_admission_preflight_and_custody_failures_never_activate(self):
        for field, value in (("admitted",False), ("restore",False), ("bad_probe",True),
                             ("drift",True), ("vault_stable",False)):
            with tempfile.TemporaryDirectory() as directory:
                f = self.fixture(directory)
                setattr(f, field, value)
                with self.assertRaises(ActivationBlocked):
                    self.run_tactical(f)
                self.assertEqual(f.changes, [])
                self.assertFalse(f.journal.path.exists())
