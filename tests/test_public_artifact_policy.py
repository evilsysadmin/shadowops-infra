import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from public_artifact_policy import inventory, violations


class PublicArtifactPolicyTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.workflows = self.root / '.github/workflows'
        self.workflows.mkdir(parents=True)
        self.upload = {'jobs': {'job': {'steps': [
            {'uses': 'actions/upload-artifact@v4',
             'with': {'name': 'receipt', 'path': 'receipt.json', 'retention-days': 1}}
        ]}}}

    def write(self, data, path=None):
        # JSON is a valid subset of YAML.
        (path or self.workflows / 'test.yml').write_text(json.dumps(data))

    def test_exact_repository_inventory(self):
        approved = json.loads((ROOT / 'config/public-artifact-policy.json').read_text())
        self.assertEqual(violations(ROOT, approved), [])

    def test_unreviewed_producer_and_widening(self):
        self.write(self.upload)
        self.assertTrue(violations(self.root, []))
        approved = inventory(self.root)
        approved[0]['classification'] = 'receipt'
        self.assertEqual(violations(self.root, approved), [])
        changed = copy.deepcopy(self.upload)
        changed['jobs']['job']['steps'][0]['with']['path'] = '**/*'
        self.write(changed)
        self.assertTrue(violations(self.root, approved))
        changed = copy.deepcopy(self.upload)
        changed['jobs']['job']['steps'][0]['with']['retention-days'] = 90
        self.write(changed)
        self.assertTrue(violations(self.root, approved))

    def test_new_composite_upload_detected(self):
        action = self.root / '.github/actions/new/action.yml'
        action.parent.mkdir(parents=True)
        self.write({'runs': {'using': 'composite', 'steps': [
            {'uses': 'actions/upload-artifact@v4', 'with': {'path': 'private.json'}}
        ]}}, action)
        self.assertTrue(violations(self.root, []))

    def test_implicit_docker_upload_requires_review(self):
        workflow = {'jobs': {'job': {'steps': [
            {'uses': 'docker/build-push-action@v7'}
        ]}}}
        self.write(workflow)
        self.assertEqual(inventory(self.root)[0]['kind'], 'docker-build-record')
        workflow['env'] = {'DOCKER_BUILD_RECORD_UPLOAD': 'false'}
        self.write(workflow)
        self.assertEqual(inventory(self.root), [])
        workflow['jobs']['job']['steps'][0]['env'] = {'DOCKER_BUILD_RECORD_UPLOAD': 'true'}
        self.write(workflow)
        self.assertTrue(violations(self.root, []))

    def test_removal_requires_pruning_stale_entry(self):
        self.write(self.upload)
        approved = inventory(self.root)
        approved[0]['classification'] = 'receipt'
        (self.workflows / 'test.yml').unlink()
        self.assertTrue(violations(self.root, approved))


if __name__ == '__main__':
    unittest.main()
