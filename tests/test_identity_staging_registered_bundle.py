"""Offline registered-consumer custody candidate; never connects to Vault."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import identity_staging_bundle as bundle
import project_onboarding as onboarding
from test_radar_identity_vault import Fake, key


class RegisteredBundleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / 'config/projects').mkdir(parents=True)
        (self.root / 'config/identity').mkdir()
        contract = onboarding.load_json(onboarding.ROOT / 'config/identity/platform-contract.json')
        for project in ('first-game', 'second-game'):
            proposal = onboarding.scaffold(project)
            contract['environments']['staging']['consumers'].append(proposal['identity_proposal']['consumer'])
            (self.root / proposal['descriptor_path']).write_text(json.dumps(proposal['descriptor']))
        (self.root / 'config/identity/platform-contract.json').write_text(json.dumps(contract))

    def test_candidate_preserves_all_custody_and_reuses_existing_proof(self):
        original = Fake().bundle
        before = deepcopy(original)
        with patch.object(bundle, 'random32', side_effect=[key(8), key(9)]) as random:
            first = bundle.registered_candidate(original, 'first-game', root=self.root)
            again = bundle.registered_candidate(first, 'first-game', root=self.root)
            second = bundle.registered_candidate(again, 'second-game', root=self.root)
        self.assertEqual(original, before)
        self.assertEqual(first, again)
        self.assertEqual(random.call_count, 2)
        expected = deepcopy(before)
        expected['consumers'].update({'first-game': 'soc1_' + key(8), 'second-game': 'soc1_' + key(9)})
        self.assertEqual(second, expected)
        bundle.validate(second, registered_root=self.root)
        service = bundle.service_config(second, registered_root=self.root)
        self.assertEqual(service['consumers'], second['consumers'])
        self.assertEqual(service['signing_seed'], before['signing_seed'])
        with self.assertRaises(bundle.BundleError):
            bundle.service_config(second)
        with self.assertRaises(bundle.BundleError):
            bundle.validate(second)  # Existing fixed operators remain fail-closed.

    def test_foreign_consumer_and_reused_proof_are_rejected(self):
        original = Fake().bundle
        for project in ('unknown-game', 'tactical-shadowops', '../first-game'):
            with self.subTest(project=project), self.assertRaises(bundle.BundleError):
                bundle.registered_candidate(original, project, root=self.root)
        foreign = deepcopy(original)
        foreign['consumers']['unknown-game'] = 'soc1_' + key(9)
        with self.assertRaises(bundle.BundleError):
            bundle.registered_candidate(foreign, 'first-game', root=self.root)
        existing = next(iter(original['consumers'].values()))[5:]
        with patch.object(bundle, 'random32', return_value=existing), self.assertRaises(bundle.BundleError):
            bundle.registered_candidate(original, 'first-game', root=self.root)


if __name__ == '__main__':
    unittest.main()
