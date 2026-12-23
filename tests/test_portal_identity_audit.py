"""Offline tests for fixed staging portal audit and redacted alias evidence."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import portal_identity_audit as audit
from game_identity_pages_history import GuestProbe

ALIAS = "shadowops-universe-staging.pages.dev"
HISTORY = "aabbccdd." + ALIAS


class FakeCloudflare:
    account = "fixture"
    def __init__(self):
        self.calls = []
    def request(self, method, path):
        self.calls.append((method, path))
        assert method == "GET"
        base = "/accounts/fixture/pages/projects/shadowops-universe-staging"
        if path == base:
            return 200, {"name": "shadowops-universe-staging", "production_branch": "main",
                         "subdomain": ALIAS, "domains": [audit.PORTAL.hostname, ALIAS]}
        if path == base + "/deployments":
            return 200, [{"url": "https://" + HISTORY,
                          "project_name": "shadowops-universe-staging"}]
        raise AssertionError("Unexpected provider endpoint")


class PortalAuditTests(unittest.TestCase):
    def test_guest_catalog_or_historical_alias_is_flagged_and_redacted(self):
        client = FakeCloudflare()
        for canonical, historical in ((200, 404), (401, 200)):
            with self.subTest(canonical=canonical, historical=historical):
                requested = []
                def public(url, method):
                    requested.append(url)
                    return canonical
                def alias(url, method):
                    requested.append(url)
                    return GuestProbe(historical if HISTORY in url else 404)
                report = audit.audit(client, public, alias)
                self.assertEqual(report["state"], "REVIEW_ANONYMOUS_200")
                self.assertNotIn(HISTORY, json.dumps(report))
                self.assertNotIn(ALIAS, json.dumps(report))
                self.assertTrue(all(any(url.startswith("https://" + host + "/")
                                        for host in (audit.PORTAL.hostname, ALIAS, HISTORY))
                                    for url in requested))
                self.assertTrue(all(method == "GET" for method, _ in client.calls))

    def test_incomplete_historic_inventory_never_certifies_protection(self):
        report = audit.audit(FakeCloudflare(), lambda *_: 401, lambda *_: GuestProbe(404))
        self.assertEqual(report["state"], "NOT_FULLY_VERIFIED")
        self.assertIs(report["aliases"]["historic_inventory_complete"], False)

    def test_only_exact_staging_portal_probed(self):
        urls = []
        def check(url, method):
            urls.append((url, method))
            return 503
        audit.audit(FakeCloudflare(), check, lambda *_: GuestProbe(404))
        self.assertEqual(set(urls), {
            ("https://staging.shadowops.dpdns.org" + path, method)
            for path in audit.CANONICAL_PATHS for method in ("HEAD", "GET")})


if __name__ == "__main__":
    unittest.main()
