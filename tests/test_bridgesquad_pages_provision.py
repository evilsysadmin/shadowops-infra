import sys
import unittest
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import bridgesquad_pages_provision as provision
import bridgesquad_pages_readiness as readiness

ACCOUNT = "a" * 32
PROJECT = f"/accounts/{ACCOUNT}/pages/projects/{readiness.PROJECT}"
ZONE = "/zones?" + urlencode({"name": readiness.ZONE, "account.id": ACCOUNT})
DNS = "/zones/z-one/dns_records?" + urlencode({"name": readiness.HOST, "per_page": 100})

class Fake:
    account = ACCOUNT
    def __init__(self, *, foreign=False, orphan=False, bad_flags=False, ignore_patch=False):
        self.project = {"name": readiness.PROJECT, "production_branch": "main",
                        "source": {"type": "github"} if foreign else None,
                        "domains": [], "subdomain": "bridgesquad-production.pages.dev",
                        "deployment_configs": {
                            "production": {"compatibility_flags": ["global_fetch_private_origin"] if bad_flags else []},
                            "preview": {"compatibility_flags": []},
                        }} if foreign or bad_flags else None
        self.orphan = orphan
        self.ignore_patch = ignore_patch
        self.writes = []

    def get(self, path):
        if path == ZONE:
            return [{"name": readiness.ZONE, "id": "z-one"}]
        if path == PROJECT:
            return self.project
        if path == PROJECT + "/domains/" + readiness.HOST:
            return None
        if path == DNS:
            return [{"name": readiness.HOST, "type": "CNAME",
                     "proxied": True, "content": "foreign.pages.dev"}] if self.orphan else []
        raise AssertionError("Unexpected Cloudflare GET: " + path)

    def write(self, method, path, data):
        self.writes.append((method, path, data))
        if method == "POST":
            self.project = {"name": readiness.PROJECT, "production_branch": "main",
                            "source": None, "domains": [], "subdomain": "bridgesquad-production.pages.dev",
                            "deployment_configs": {"production": {}, "preview": {}}}
            return self.project
        if not self.ignore_patch:
            self.project["deployment_configs"] = data["deployment_configs"]
        return self.project

class ProvisionTests(unittest.TestCase):
    def test_write_transport_reuses_common_error_sanitization(self):
        import json
        from urllib.error import HTTPError
        from unittest.mock import MagicMock, patch
        cloud = provision.Client.__new__(provision.Client)
        cloud.account = ACCOUNT
        cloud._token = "synthetic-token"
        path = "/accounts/" + ACCOUNT + "/pages/projects"
        payload = {"name": readiness.PROJECT, "production_branch": "main"}
        self.assertIs(provision.safe_provider_code, provision.shared.safe_provider_code)
        with patch.object(provision.shared.urllib.request, "urlopen") as opener:
            response = opener.return_value.__enter__.return_value
            response.status = 201
            response.read.return_value = json.dumps({"success": True, "result": payload}).encode()
            self.assertEqual(cloud.write("POST", path, payload), payload)
            request = opener.call_args.args[0]
            self.assertEqual(request.full_url, readiness.API + path)
            self.assertEqual(request.get_method(), "POST")
            self.assertEqual(request.get_header("Authorization"), "Bearer synthetic-token")
            self.assertEqual(json.loads(request.data), payload)
            response.read.assert_called_once_with(2_000_001)
            response.status = 400
            response.read.return_value = b'{"errors":[{"code":1234,"message":"private detail"}]}'
            with self.assertRaisesRegex(provision.ProvisionError, r"HTTP 400.*API 1234") as failure:
                cloud.write("POST", path, payload)
            self.assertNotIn("private detail", str(failure.exception))
            self.assertEqual(opener.call_count, 2)

    def test_adapter_delegates_to_shared_engine_with_own_scope(self):
        from unittest.mock import patch
        cloud = Fake()
        with patch.object(provision.shared, "ensure", return_value={"proof": True}) as engine:
            self.assertEqual(provision.ensure(cloud), {"proof": True})
            engine.assert_called_once_with(cloud, project_name=readiness.PROJECT,
                                           inspect=readiness.inspect, error=provision.ProvisionError)

    def test_empty_inventory_creates_only_project_and_two_private_modes(self):
        cloud = Fake()
        receipt = provision.ensure(cloud)
        self.assertEqual(receipt["deployed"], "false")
        self.assertEqual(receipt["domain"], "absent")
        self.assertEqual(receipt["dns"], "absent")
        self.assertEqual([item[0] for item in cloud.writes], ["POST", "PATCH"])
        self.assertNotIn("/domains", str(cloud.writes))
        for key in ("production", "preview"):
            self.assertIs(cloud.project["deployment_configs"][key]["fail_open"], False)
            self.assertIn("global_fetch_strictly_public",
                          cloud.project["deployment_configs"][key]["compatibility_flags"])

    def test_converged_project_performs_no_writes(self):
        cloud = Fake()
        before = provision.ensure(cloud)
        cloud.writes.clear()
        cloud.project["deployment_configs"]["production"]["compatibility_flags"].append("other_existing_flag")
        self.assertEqual(provision.ensure(cloud), before)
        self.assertEqual(cloud.writes, [])

    def test_drift_repairs_only_existing_project_and_preserves_flags(self):
        cloud = Fake()
        provision.ensure(cloud)
        cloud.writes.clear()
        cloud.project["deployment_configs"]["preview"]["fail_open"] = True
        cloud.project["deployment_configs"]["preview"]["compatibility_flags"].append("other_existing_flag")
        provision.ensure(cloud)
        self.assertEqual([w[0] for w in cloud.writes], ["PATCH"])
        self.assertIs(cloud.project["deployment_configs"]["preview"]["fail_open"], False)
        self.assertIn("other_existing_flag", cloud.project["deployment_configs"]["preview"]["compatibility_flags"])
        cloud.writes.clear()
        provision.ensure(cloud)
        self.assertEqual(cloud.writes, [])

    def test_workflow_pr_contracts_do_not_share_live_concurrency(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/bridgesquad-pages-provision.yml").read_text()
        contracts, live = workflow.split("\n  create-private-project:\n", 1)
        self.assertIn("format('bridgesquad-pages-provision-pr-{0}', github.event.pull_request.number)", contracts)
        self.assertIn("|| 'shadowops-bridgesquad-empty-project'", contracts)
        self.assertIn("cancel-in-progress: false", contracts)
        self.assertNotIn("secrets.", contracts)
        self.assertIn("github.ref == 'refs/heads/main'", live)
        self.assertIn("environment:\n      name: staging", live)
        self.assertNotIn("github.event_name == 'pull_request'", live)

    def test_foreign_project_and_orphan_dns_rejected_before_any_write(self):
        for cloud in (Fake(foreign=True), Fake(orphan=True), Fake(bad_flags=True)):
            with self.subTest(cloud=cloud.__dict__), self.assertRaises(
                    (provision.ProvisionError, readiness.InventoryError)):
                provision.ensure(cloud)
            self.assertEqual(cloud.writes, [])

    def test_failure_to_confirm_policy_is_fatal(self):
        cloud = Fake(ignore_patch=True)
        with self.assertRaises(provision.ProvisionError):
            provision.ensure(cloud)
        self.assertEqual([w[0] for w in cloud.writes], ["POST", "PATCH"])

    def test_real_client_rejects_writes_outside_exact_dedicated_project(self):
        cloud = provision.Client.__new__(provision.Client)
        cloud.account = ACCOUNT
        cloud._token = "unused-test-credential"
        for method, path, payload in (
            ("POST", "/accounts/" + ACCOUNT + "/pages/projects/other", {}),
            ("POST", "/zones/z-one/dns_records", {"name": readiness.HOST}),
            ("PATCH", PROJECT + "/domains/" + readiness.HOST, {}),
            ("DELETE", PROJECT, {}),
            ("POST", "/accounts/" + ACCOUNT + "/pages/projects", {"name": "other", "production_branch": "main"}),
            ("PATCH", PROJECT, {"deployment_configs": {
                "production": {"fail_open": True, "compatibility_flags": ["global_fetch_strictly_public"]},
                "preview": {"fail_open": False, "compatibility_flags": ["global_fetch_strictly_public"]},
            }}),
            ("PATCH", PROJECT, {"deployment_configs": {
                "production": {"fail_open": False, "compatibility_flags": ["global_fetch_private_origin"]},
                "preview": {"fail_open": False, "compatibility_flags": ["global_fetch_strictly_public"]},
            }}),
        ):
            with self.subTest(method=method, path=path), self.assertRaises(provision.ProvisionError):
                cloud.write(method, path, payload)

    def test_present_project_with_foreign_custom_domain_refuses_modification(self):
        cloud = Fake()
        cloud.project = {"name": readiness.PROJECT, "production_branch": "main",
            "source": None, "domains": ["other.shadowops.dpdns.org"],
            "subdomain": "bridgesquad-production.pages.dev",
            "deployment_configs": {"production": {}, "preview": {}}}
        with self.assertRaises(readiness.InventoryError):
            provision.ensure(cloud)
        self.assertEqual(cloud.writes, [])


if __name__ == "__main__":
    unittest.main()
