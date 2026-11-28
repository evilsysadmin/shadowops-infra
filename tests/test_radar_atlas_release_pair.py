import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from test_identity_staging_atlas_release_pair import inspect, pair, OLD, NEW
from identity_staging_atlas_transition import CONFIG, SNOOKER_CONFIG, STARADVS_CONFIG, AtlasTransitionBlocked
from identity_staging_atlas_release_pair import live_release, ReleaseCheckpoint
from identity_staging_atlas_policy import validate_atlas_compose, AtlasPolicyError
import radar_atlas_release_pair as radar


class RadarPairTests(unittest.TestCase):
    def test_exact_mount_and_legacy_isolation(self):
        for path in (CONFIG, SNOOKER_CONFIG, STARADVS_CONFIG, radar.RADAR_CONFIG):
            self.assertEqual(radar.observe_release(inspect(path)), pair(path))
        with self.assertRaises(AtlasTransitionBlocked):
            live_release(inspect(radar.RADAR_CONFIG))
        for change in ("foreign", "writable"):
            rows = inspect(radar.RADAR_CONFIG)
            if change == "foreign":
                rows[0]["Mounts"][0]["Source"] = "/tmp/foreign"
            else:
                rows[0]["Mounts"][0]["RW"] = True
            with self.assertRaises(AtlasTransitionBlocked):
                radar.observe_release(rows)

    def test_transition_only_to_radar_and_exact_rollback(self):
        for old in (CONFIG, SNOOKER_CONFIG, STARADVS_CONFIG):
            previous, candidate = pair(old), pair(radar.RADAR_CONFIG, NEW, "d"*40)
            with tempfile.TemporaryDirectory() as tmp:
                journal = radar.RadarCheckpoint(tmp, expected_uid=os.getuid())
                changes = []
                with self.assertRaisesRegex(AtlasTransitionBlocked, "previous release verified"):
                    radar.guarded_release(previous, candidate, journal=journal,
                                          activate=changes.append, verify=lambda p:p == previous)
                self.assertEqual(changes, [candidate, previous])
                self.assertFalse(journal.path.exists())
        with self.assertRaises(AtlasTransitionBlocked):
            radar.check_pair(candidate, previous)
        with self.assertRaises(AtlasTransitionBlocked):
            radar.check_pair(previous, pair(radar.RADAR_CONFIG, OLD, "d"*40))

    def test_shared_checkpoint_retained_on_unverified_rollback(self):
        previous, candidate = pair(STARADVS_CONFIG), pair(radar.RADAR_CONFIG)
        with tempfile.TemporaryDirectory() as tmp:
            journal = radar.RadarCheckpoint(tmp, expected_uid=os.getuid())
            with self.assertRaisesRegex(AtlasTransitionBlocked, "checkpoint retained"):
                radar.guarded_release(previous, candidate, journal=journal,
                                      activate=lambda _:None, verify=lambda _:False)
            self.assertEqual(json.loads(journal.path.read_text()), {"previous":previous,"candidate":candidate})
            with self.assertRaises(AtlasTransitionBlocked):
                ReleaseCheckpoint(tmp, expected_uid=os.getuid()).clear(previous,candidate)
            self.assertTrue(journal.path.exists())
            journal.clear(previous,candidate)
            radar.guarded_release(previous,candidate,journal=journal,activate=lambda _:None,verify=lambda _:True)
            self.assertFalse(journal.path.exists())

    def test_legacy_policy_does_not_accept_new_mount(self):
        with self.assertRaises(AtlasPolicyError):
            validate_atlas_compose({},OLD,config_source=radar.RADAR_CONFIG)
        with self.assertRaises(AtlasPolicyError):
            radar.validate_compose({},pair(radar.RADAR_CONFIG))
        with self.assertRaises(AtlasTransitionBlocked):
            radar.validate_compose({},pair("/tmp/foreign"))


if __name__ == "__main__":
    unittest.main()
