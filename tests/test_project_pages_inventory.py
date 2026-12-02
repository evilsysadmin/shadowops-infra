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
                           ("other-staging", "other.shadowops.dpdns.org")]:
            with self.assertRaises(pages.InventoryError):
                pages.inspect(cf, project_name=name, hostname=host)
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
