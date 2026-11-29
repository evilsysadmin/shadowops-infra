from copy import deepcopy
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from test_cyberradar_identity_custody import RadarCustodyTests
from test_identity_staging_atlas_release_pair import pair, NEW
from identity_staging_atlas_transition import STARADVS_CONFIG, AtlasTransitionBlocked
from radar_atlas_release_pair import RADAR_CONFIG, RadarCheckpoint
import radar_atlas_activation as activation


class Fixture:
    def __init__(self, directory):
        self.active, self.vault = RadarCustodyTests().configs()
        self.previous = pair(STARADVS_CONFIG)
        self.candidate = pair(RADAR_CONFIG, NEW, "d"*40)
        self.current = self.previous
        self.configs = {self.previous["config"]:deepcopy(self.active)}
        self.journal = RadarCheckpoint(directory, expected_uid=os.getuid())
        self.changes = []
        self.probes = []
        self.callbacks = []
        self.restore = True
        self.admitted = True
        self.vault_stable = True
        self.bad_probe = False
        self.bad_candidate = False
        self.bad_rollback = False
        self.drift = False

    def stage(self, path, config):
        self.configs[path] = deepcopy(config)

    def probe(self, item):
        self.probes.append(item)
        if self.drift:
            self.configs[self.previous["config"]]["signing_seed"] = "drift"
        return not self.bad_probe

    def ready(self, callbacks):
        self.callbacks.append(callbacks)
        if self.current == self.candidate:
            return not self.bad_candidate
        return not (self.changes and self.bad_rollback)

    def activate(self, item):
        self.changes.append(item)
        self.current = item

    def run(self):
        # Compose policy itself has independent contract tests.
        with patch.object(activation, "validate_compose") as compose:
            result = activation.activate_radar(
                self.previous, self.candidate, active=self.active, vault_service=self.vault,
                journal=self.journal, restore_ready=lambda:self.restore,
                custody_ready=lambda:self.vault_stable,
                image_admitted=lambda _:self.admitted, observe=lambda:self.current,
                public_sha=lambda:self.current["source_sha"],
                load_config=lambda p:deepcopy(self.configs[p]), stage_config=self.stage,
                compose_config=lambda _: {}, preflight=self.probe, callbacks_ready=self.ready,
                activate=self.activate)
            self.assert_compose = compose.call_count
            return result


class ActivationTests(unittest.TestCase):
    def test_success_checks_both_images_and_all_consumers(self):
        with tempfile.TemporaryDirectory() as directory:
            f = Fixture(directory)
            result = f.run()
            self.assertEqual(f.assert_compose, 2)
            self.assertEqual(f.probes, [f.previous, f.candidate])
            self.assertEqual(f.changes, [f.candidate])
            self.assertEqual(set(f.callbacks[-1]), set(f.active["consumers"]) | {"cyberradar"})
            self.assertEqual(f.callbacks[-1]["cyberradar"],
                             "https://staging.cyberradar.shadowops.dpdns.org/?shadowops=central")
            self.assertEqual(result["source_sha"], f.candidate["source_sha"])
            self.assertFalse(f.journal.path.exists())

    def test_failed_admission_or_preflight_never_activates(self):
        for field, value in (("restore",False),("admitted",False),("bad_probe",True),("drift",True),("vault_stable",False)):
            with tempfile.TemporaryDirectory() as directory:
                f = Fixture(directory)
                setattr(f,field,value)
                with self.assertRaises(activation.ActivationBlocked):
                    f.run()
                self.assertEqual(f.changes, [])
                self.assertFalse(f.journal.path.exists())

    def test_pending_transition_blocks_before_staging_or_probes(self):
        with tempfile.TemporaryDirectory() as directory:
            f = Fixture(directory)
            f.journal.begin(f.previous, f.candidate)
            with self.assertRaisesRegex(activation.ActivationBlocked, "Pending"):
                f.run()
            self.assertEqual(f.changes, [])
            self.assertEqual(f.probes, [])
            self.assertNotIn(f.candidate["config"], f.configs)
            self.assertTrue(f.journal.path.exists())

    def test_candidate_failure_verifies_previous_consumers_and_retains_failed_rollback(self):
        for rollback_bad in (False,True):
            with tempfile.TemporaryDirectory() as directory:
                f = Fixture(directory)
                f.bad_candidate = True
                f.bad_rollback = rollback_bad
                with self.assertRaises(AtlasTransitionBlocked):
                    f.run()
                self.assertEqual(f.changes,[f.candidate,f.previous])
                self.assertEqual(set(f.callbacks[-1]),set(f.active["consumers"]))
                self.assertEqual(f.journal.path.exists(),rollback_bad)


if __name__ == "__main__":
    unittest.main()
