import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_release_admission as shared
import tactical_source_admission as tactical
import bridgesquad_source_admission as bridge


class SharedPolicyTests(unittest.TestCase):
    def test_existing_adapters_share_core_without_weakening_bridge(self):
        self.assertIs(tactical.AdmissionError, shared.AdmissionError)
        self.assertIs(bridge.AdmissionError, shared.AdmissionError)
        self.assertEqual(tactical.POLICY.max_zip, tactical.MAX_ZIP)
        self.assertEqual(bridge.POLICY.max_zip, bridge.MAX_ZIP)
        self.assertTrue(bridge.POLICY.require_head_repository)
        self.assertTrue(bridge.POLICY.require_artifact_run)

    def test_new_policy_defaults_strict_and_rejects_untrusted_paths(self):
        args = ("evilsysadmin/new-game", "ci.yml", (("validate", frozenset({"Build"})),),
                "new-game-staging-", 1000)
        policy = shared.ReleasePolicy(*args)
        self.assertTrue(policy.require_head_repository)
        self.assertTrue(policy.require_artifact_run)
        for index, value in ((0, "attacker/game"), (1, "../ci.yml"),
                             (3, "../release-"), (4, True), (2, ())):
            bad = list(args)
            bad[index] = value
            with self.assertRaises(shared.AdmissionError):
                shared.ReleasePolicy(*bad)

if __name__ == "__main__":
    unittest.main()
