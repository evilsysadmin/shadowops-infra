from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_pages_inventory as pages
import project_onboarding as onboarding
from test_tactical_pages_readiness import FakeCloudflare, inventory, own_project, own_record, ACCOUNT, ZONES


class SharedPagesTests(unittest.TestCase):
    def test_second_project_uses_its_own_exact_resources(self):
        name = "another-staging"
        host = "staging.another.shadowops.dpdns.org"
        project = f"/accounts/{ACCOUNT}/pages/projects/{name}"
        dns = "/zones/zone-id/dns_records?" + urlencode({"name": host, "per_page": 100})
        cf = FakeCloudflare({ZONES: [{"name": pages.ZONE, "id": "zone-id"}],
                            project: None, dns: []})
        result = pages.inspect(cf, project_name=name, hostname=host)
        self.assertEqual(result["project"], "absent")
        self.assertEqual(cf.read_paths, [ZONES, project, dns])

    def test_rejects_nonstaging_before_any_provider_read(self):
        cf = FakeCloudflare({})
        for name, host in [("other-production", "staging.other.shadowops.dpdns.org"),
                           ("other-staging", "other.shadowops.dpdns.org"),
                           ("bridgesquad-production", "bridgesquad.shadowops.dpdns.org")]:
            with self.assertRaises(pages.InventoryError):
                pages.inspect(cf, project_name=name, hostname=host)
        self.assertEqual(cf.read_paths, [])
        with self.assertRaises(pages.InventoryError):
            pages.observe_canonical(cf, project_name="bridgesquad-production",
                                    hostname="bridgesquad.shadowops.dpdns.org")
        self.assertEqual(cf.read_paths, [])

    def test_preflight_separates_absent_partial_present_and_blocked(self):
        for cf, expected in [(inventory(), "absent"),
                             (inventory(own_project()), "partial"),
                             (inventory(own_project(), {"name": "staging.tactical.shadowops.dpdns.org", "status": "active"}, [own_record()]), "present"),
                             (inventory(records=[own_record()]), "blocked")]:
            receipt = onboarding.pages_preflight("tactical-shadowops", client=cf)
            self.assertEqual(receipt["status"], expected)
            self.assertEqual(receipt["deployment"], "not-verified")

    def test_provider_error_details_do_not_escape_receipt(self):
        with patch.object(pages, "inspect", side_effect=pages.InventoryError("synthetic private detail")):
            receipt = onboarding.pages_preflight("tactical-shadowops", client=None)
        self.assertEqual(receipt["reason"], "inventory-unverified")
        self.assertNotIn("synthetic private detail", str(receipt))

    def test_canonical_observation_ignores_preview_and_requires_exact_metadata(self):
        host = "staging.tactical.shadowops.dpdns.org"
        deployment = {"environment": "production", "is_skipped": False,
                      "latest_stage": {"status": "success"},
                      "deployment_trigger": {"type": "ad_hoc", "metadata": {
                          "branch": "main", "commit_dirty": False, "commit_hash": "a"*40}}}
        project = dict(own_project(), canonical_deployment=deployment,
                       latest_deployment={"environment": "preview"})
        def observe(p):
            return pages.observe_canonical(
                inventory(p, {"name": host, "status": "active"}, [own_record()]),
                project_name="tactical-staging", hostname=host)
        result = observe(project)
        self.assertEqual(result["canonical_sha"], "a"*40)
        self.assertEqual(result["status"], "canonical-observed")
        self.assertEqual(result["deployment"], "not-verified")
        self.assertEqual(result["identity_gate"], "not-verified")
        for bad in (None, dict(deployment, environment="preview"),
                    dict(deployment, is_skipped=True),
                    dict(deployment, latest_stage={"status": "failure"}),
                    dict(deployment, deployment_trigger={"type": "ad_hoc", "metadata": {
                        "branch": "main", "commit_dirty": True, "commit_hash": "a"*40}})):
            with self.subTest(bad=bad):
                result = observe(dict(project, canonical_deployment=bad))
                self.assertEqual(result["status"], "blocked")
                self.assertNotIn("canonical_sha", result)
