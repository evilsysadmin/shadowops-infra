import sys
import unittest
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import bridgesquad_pages_readiness as readiness


ACCOUNT = "a" * 32
ZONE_ID = "zone-id"
QUERY = urlencode({"name": readiness.ZONE, "account.id": ACCOUNT})
ZONES = "/zones?" + QUERY
PROJECT = f"/accounts/{ACCOUNT}/pages/projects/{readiness.PROJECT}"
DOMAIN = PROJECT + "/domains/" + readiness.HOST
DNS = "/zones/" + ZONE_ID + "/dns_records?" + urlencode(
    {"name": readiness.HOST, "per_page": 100}
)
ALIAS = "bridgesquad-production.pages.dev"


class FakeCloudflare:
    account = ACCOUNT

    def __init__(self, data):
        self.data = data
        self.read_paths = []

    def get(self, path):
        self.read_paths.append(path)
        if path not in self.data:
            raise AssertionError("Unexpected read path: " + path)
        return self.data[path]


def inventory(project=None, domain=None, records=None, zones=None):
    data = {
        ZONES: [{"name": readiness.ZONE, "id": ZONE_ID}] if zones is None else zones,
        PROJECT: project,
        DNS: [] if records is None else records,
    }
    if project is not None:
        data[DOMAIN] = domain
    return FakeCloudflare(data)


def own_project():
    return {"name": readiness.PROJECT, "production_branch": "main",
            "subdomain": ALIAS, "source": None, "domains": []}


def own_record():
    return {"name": readiness.HOST, "type": "CNAME",
            "content": ALIAS, "proxied": True}


class BridgeSquadReadinessTests(unittest.TestCase):
    def test_fixed_production_entry_point_matches_adapter_and_exact_paths(self):
        import project_pages_inventory as shared
        first, second = inventory(), inventory()
        self.assertEqual(readiness.inspect(first), shared.inspect_bridgesquad_production(second))
        self.assertEqual(first.read_paths, [ZONES, PROJECT, DNS])
        self.assertEqual(second.read_paths, first.read_paths)

    def test_shared_get_transport_preserves_read_only_contract(self):
        import json
        from unittest.mock import patch
        import project_pages_inventory as shared
        import tactical_pages_readiness as tactical
        self.assertIs(readiness.CloudflareClient, shared.CloudflareClient)
        self.assertIs(tactical.CloudflareClient, shared.CloudflareClient)
        self.assertIs(readiness.InventoryError, shared.InventoryError)
        client = readiness.CloudflareClient({
            "CLOUDFLARE_ACCOUNT_ID": ACCOUNT,
            "CLOUDFLARE_API_TOKEN": "synthetic-token",
        })
        with patch.object(shared.urllib.request, "urlopen") as opener:
            response = opener.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = json.dumps({"success": True, "result": own_project()}).encode()
            self.assertEqual(client.get(PROJECT), own_project())
            request = opener.call_args.args[0]
            self.assertEqual(request.get_method(), "GET")
            self.assertEqual(request.full_url, shared.API + PROJECT)
            self.assertEqual(request.get_header("Authorization"), "Bearer synthetic-token")
            response.read.assert_called_once_with(2_000_001)
            for unsafe in ("https://example.invalid", "/../foreign", "/https://example.invalid"):
                with self.assertRaises(readiness.InventoryError):
                    client.get(unsafe)
            self.assertEqual(opener.call_count, 1)
            response.status = 404
            self.assertIsNone(client.get(PROJECT))
            response.status = 403
            response.read.return_value = b'private provider detail'
            with self.assertRaisesRegex(readiness.InventoryError, "HTTP 403") as failure:
                client.get(PROJECT)
            self.assertNotIn("private provider detail", str(failure.exception))

    def test_absent_resources_are_safe_and_not_claimed_as_deployed(self):
        cf = inventory()
        self.assertEqual(readiness.inspect(cf), {
            "project": "absent", "domain": "absent", "dns": "absent",
            "identity_gate": "not-verified", "deployment": "not-verified"})
        self.assertEqual(cf.read_paths, [ZONES, PROJECT, DNS])

    def test_existing_owned_project_domain_dns_still_does_not_prove_identity(self):
        project = own_project()
        project["domains"] = [readiness.HOST, ALIAS]
        cf = inventory(project, {"name": readiness.HOST, "status": "active"},
                       [own_record()])
        self.assertEqual(readiness.inspect(cf)["dns"], "present")
        self.assertEqual(readiness.inspect(cf)["identity_gate"], "not-verified")

    def test_project_with_foreign_branch_or_source_is_rejected(self):
        for changed in ({"production_branch": "production"},
                        {"source": {"type": "github"}}):
            project = own_project()
            project.update(changed)
            with self.subTest(changed=changed), self.assertRaises(readiness.InventoryError):
                readiness.inspect(inventory(project))

    def test_unknown_alias_or_foreign_domain_is_rejected(self):
        for changed in ({"subdomain": "another-game.pages.dev"},
                        {"domains": ["staging.other.shadowops.dpdns.org"]}):
            project = own_project()
            project.update(changed)
            with self.subTest(changed=changed), self.assertRaises(readiness.InventoryError):
                readiness.inspect(inventory(project))

    def test_existing_dns_without_project_fails_closed(self):
        with self.assertRaises(readiness.InventoryError):
            readiness.inspect(inventory(records=[own_record()]))

    def test_wrong_dns_target_or_unproxied_record_fails_closed(self):
        for changed in ({"content": "foreign.pages.dev"}, {"proxied": False},
                        {"type": "A"}):
            record = own_record()
            record.update(changed)
            with self.subTest(changed=changed), self.assertRaises(readiness.InventoryError):
                readiness.inspect(inventory(own_project(), records=[record]))

    def test_duplicate_dns_or_ambiguous_zone_fails_closed(self):
        with self.assertRaises(readiness.InventoryError):
            readiness.inspect(inventory(own_project(), records=[own_record(), own_record()]))
        with self.assertRaises(readiness.InventoryError):
            readiness.inspect(inventory(zones=[{"name": readiness.ZONE, "id": "one"},
                                               {"name": readiness.ZONE, "id": "two"}]))

    def test_unhealthy_or_inconsistent_pages_domain_fails_closed(self):
        project = own_project()
        project["domains"] = [readiness.HOST]
        with self.assertRaises(readiness.InventoryError):
            readiness.inspect(inventory(project, domain=None))
        with self.assertRaises(readiness.InventoryError):
            readiness.inspect(inventory(project, {"name": readiness.HOST, "status": "error"}))


    def test_exact_pages_alias_expected_and_no_proof_of_production_login(self):
        project = own_project()
        project["domains"] = [readiness.HOST, ALIAS]
        found = readiness.inspect(inventory(project, {"name": readiness.HOST, "status": "active"}, [own_record()]))
        self.assertEqual(found, {"project": "present", "domain": "present", "dns": "present",
                                 "identity_gate": "not-verified", "deployment": "not-verified"})


    def test_credentials_are_required_and_no_default_account_is_assumed(self):
        with self.assertRaises(readiness.InventoryError):
            readiness.CloudflareClient({})
        with self.assertRaises(readiness.InventoryError):
            readiness.CloudflareClient({"CLOUDFLARE_ACCOUNT_ID": ACCOUNT})


if __name__ == "__main__":
    unittest.main()
