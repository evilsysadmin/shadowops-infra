"""Offline onboarding contracts; never contact providers."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_onboarding as onboarding


class OnboardingTests(unittest.TestCase):
    def setUp(self):
        self.identity = onboarding.load_json(onboarding.ROOT / "config/identity/platform-contract.json")
        self.item = onboarding.load_json(onboarding.ROOT / "config/projects/tactical-shadowops.json")

    def test_pilot_valid_and_plan_deterministic(self):
        original = deepcopy(self.item)
        self.assertEqual(onboarding.validate(self.item, self.identity), original)
        result = onboarding.plan("tactical-shadowops")
        self.assertEqual(result, onboarding.plan("tactical-shadowops"))
        self.assertEqual(result["live_state"], "unverified")
        self.assertEqual(result["mode"], "plan-only")
        self.assertEqual(result["deferred"]["persistence"]["database"], "shadowops_tactical_staging")
        seen = set()
        for phase in result["phases"]:
            self.assertLessEqual(set(phase["requires"]), seen)
            self.assertNotIn(phase["id"], seen)
            seen.add(phase["id"])
        self.assertNotIn("backend", seen)

    def test_invalid_inputs_fail_closed(self):
        for mutation in (
            lambda x: x.update(environment="production"),
            lambda x: x.update(schema_version=True),
            lambda x: x.update(extra="unexpected"),
            lambda x: x["source"].update(repository="another-owner/tactical-shadowops"),
            lambda x: x["source"].update(read_secret="secret-value"),
            lambda x: x["identity"].update(audience="football"),
            lambda x: x["frontend"].update(hostname="staging.football.shadowops.dpdns.org"),
            lambda x: x["frontend"].update(project="tactical-production"),
            lambda x: x["backend"].update(rollout="immediate"),
            lambda x: x["persistence"].update(database="shadowops_identity_staging"),
            lambda x: x.update(backend=None),
        ):
            item = deepcopy(self.item)
            mutation(item)
            with self.assertRaises(onboarding.OnboardingError):
                onboarding.validate(item, self.identity)

    def test_optional_services_and_public_source(self):
        item = deepcopy(self.item)
        item.update(backend=None, persistence=None)
        item["source"].update(access="public", read_secret=None)
        self.assertEqual(onboarding.validate(item, self.identity), item)

    def test_catalog_blocks_resource_collision_and_unknown_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config/identity").mkdir(parents=True)
            (root / "config/projects").mkdir()
            (root / "config/identity/platform-contract.json").write_text(json.dumps(self.identity))
            (root / "config/projects/tactical-shadowops.json").write_text(json.dumps(self.item))
            duplicate = deepcopy(self.item)
            duplicate["project"] = "another-game"
            duplicate["source"]["repository"] = "evilsysadmin/another-game"
            (root / "config/projects/another-game.json").write_text(json.dumps(duplicate))
            with self.assertRaisesRegex(onboarding.OnboardingError, "Duplicate project resource"):
                onboarding.catalog(root)
        with self.assertRaises(onboarding.OnboardingError):
            onboarding.plan("unknown")

    def test_duplicate_json_keys_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "descriptor.json"
            path.write_text('{"schema_version":1,"schema_version":2}')
            with self.assertRaises(onboarding.OnboardingError):
                onboarding.load_json(path)


if __name__ == "__main__":
    unittest.main()
