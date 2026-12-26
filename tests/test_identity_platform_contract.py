"""P0 platform identity topology tests: design-only, no network and no secrets."""
import json
import re
from pathlib import Path
import unittest
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "config" / "identity" / "platform-contract.json"


class IdentityPlatformContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(CONTRACT.read_text(encoding="utf-8"))
        cls.stage = cls.data["environments"]["staging"]
        cls.prod = cls.data["environments"]["production"]

    def test_rbac_ci_keeps_real_mongo_gate_and_isolated_checkout(self):
        flow = (ROOT / ".github/workflows/identity-rbac.yml").read_text()
        self.assertIn("group: identity-rbac-${{ github.event_name == 'pull_request' && github.event.pull_request.number || github.run_id }}", flow)
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", flow)
        self.assertIn("persist-credentials: false", flow)
        self.assertIn("sparse-checkout: |\n            /services/identity/rbac/\n          sparse-checkout-cone-mode: false", flow)
        self.assertIn("run: bash services/identity/rbac/ci.sh", flow)
        self.assertEqual(flow.count("'services/identity/revocation/**'"), 2)
        self.assertEqual(flow.count("'services/identity/rbac/**'"), 2)
        self.assertNotIn("secrets.", flow)

    def test_identity_go_workflows_cancel_only_obsolete_pr_revisions(self):
        for name in ("identity-core", "identity-mongo", "identity-replica"):
            with self.subTest(workflow=name):
                flow = (ROOT / ".github/workflows" / (name + ".yml")).read_text()
                self.assertIn("group: " + name + "-${{ github.event_name == 'pull_request' && github.event.pull_request.number || github.run_id }}", flow)
                self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", flow)
                self.assertIn("persist-credentials: false", flow)
                self.assertEqual(flow.count("'services/identity/**'"), 2)
                self.assertIn("go test -race -count=1", flow)
                self.assertNotIn("secrets.", flow)

    def test_explicitly_target_not_current_operational_state(self):
        self.assertEqual(self.data["status"], "design-only-not-deployed")
        self.assertEqual(set(self.data["environments"]), {"staging", "production"})
        self.assertIn("/issues/287", self.data["issue"])

    def test_admin_inventory_and_labels_cover_reviewed_staging_audiences(self):
        expected = {a["audience"] for a in self.stage["consumers"]}
        inventory = (ROOT / "services/identity/admininventory/inventory.go").read_text()
        match = re.search(r"var accessApplications = \[\]string\{(.*?)\}", inventory, re.S)
        self.assertIsNotNone(match)
        audiences = re.findall(r'"([a-z0-9-]+)"', match.group(1))
        self.assertEqual(len(audiences), len(set(audiences)))
        self.assertEqual(set(audiences), expected)
        ui = (ROOT / "services/identity/websession/assets/admin.js").read_text()
        games = re.search(r"const gameLabels=\{(.*?)\};", ui).group(1)
        other = re.search(r"const otherLabels=\{(.*?)\};", ui).group(1)
        game_ids = set(re.findall(r"'([a-z0-9-]+)':", games))
        other_ids = set(re.findall(r"'([a-z0-9-]+)':", other))
        self.assertEqual(game_ids | other_ids, expected)
        self.assertFalse(game_ids & other_ids)
        self.assertEqual(other_ids, {"universe-portal", "cka-simulator", "cyberradar"})
        self.assertEqual(len(game_ids), 10)

    def test_explicit_staging_only_consumers_and_distinct_environment_origins(self):
        stage = {a["audience"]: a["origin"] for a in self.stage["consumers"]}
        prod = {a["audience"]: a["origin"] for a in self.prod["consumers"]}
        self.assertEqual(set(stage), {"chess-studio", "chronicles", "cka-simulator", "football", "pawn-action", "snooker", "staradvs", "bridgesquad", "cyberradar", "tactical", "blackprotocol", "tactics", "universe-portal"})
        self.assertEqual(set(stage) - set(prod), {"football", "pawn-action", "snooker", "staradvs", "cyberradar", "tactical", "blackprotocol", "tactics", "universe-portal"})
        self.assertEqual(set(prod), {"chess-studio", "chronicles", "cka-simulator", "bridgesquad"})
        self.assertEqual(stage['pawn-action'], 'https://staging.pawnaction.shadowops.dpdns.org')
        self.assertEqual(next(c for c in self.stage['consumers'] if c['audience'] == 'pawn-action')['status'], 'explicit-opt-in-required-not-activated')
        self.assertEqual(stage["staradvs"], "https://staging.staradvs.shadowops.dpdns.org")
        self.assertEqual(next(c for c in self.stage["consumers"] if c["audience"] == "staradvs")["status"], "explicit-opt-in-required-not-activated")
        self.assertNotIn("staradvs", prod)
        self.assertEqual(stage["cyberradar"], "https://staging.cyberradar.shadowops.dpdns.org")
        self.assertEqual(next(c for c in self.stage["consumers"] if c["audience"] == "cyberradar")["status"], "explicit-opt-in-required-not-activated")
        self.assertNotIn("cyberradar", prod)
        self.assertEqual(stage["blackprotocol"], "https://staging.blackprotocol.shadowops.dpdns.org")
        self.assertEqual(next(c for c in self.stage["consumers"] if c["audience"] == "blackprotocol")["status"], "explicit-opt-in-required-not-activated")
        self.assertNotIn("blackprotocol", prod)
        self.assertEqual(stage["tactics"], "https://staging.tactics.shadowops.dpdns.org")
        self.assertEqual(next(c for c in self.stage["consumers"] if c["audience"] == "tactics")["status"], "explicit-opt-in-required-not-activated")
        self.assertNotIn("tactics", prod)
        self.assertEqual(stage["universe-portal"], "https://staging.shadowops.dpdns.org")
        self.assertNotIn("universe-portal", prod)
        self.assertEqual(next(c for c in self.stage["consumers"] if c["audience"] == "universe-portal")["status"], "explicit-opt-in-required-not-activated")
        self.assertNotIn('pawn-action', prod)
        self.assertEqual(prod["bridgesquad"], "https://bridgesquad.shadowops.dpdns.org")
        # Same audience name, isolated per environment: distinct issuer, origin, proof and keys.
        self.assertEqual(stage["bridgesquad"], "https://staging.bridgesquad.shadowops.dpdns.org")
        self.assertEqual(next(c for c in self.stage["consumers"] if c["audience"] == "bridgesquad")["status"], "explicit-opt-in-required-not-activated")
        bridge = next(c for c in self.prod["consumers"] if c["audience"] == "bridgesquad")
        self.assertEqual(bridge["status"], "not-provisioned")
        self.assertFalse(set(stage.values()) & set(prod.values()))
        for origin in stage.values():
            self.assertEqual(urlsplit(origin).scheme, "https")
            self.assertIn("staging.", origin)
        for origin in prod.values():
            self.assertEqual(urlsplit(origin).scheme, "https")
            self.assertNotIn("staging.", origin)

    def test_separate_trust_and_state_per_environment(self):
        fields = ["issuer", "dns_host", "database", "database_role", "signing_key_scope"]
        for field in fields:
            self.assertTrue(self.stage[field])
            self.assertTrue(self.prod[field])
            self.assertNotEqual(self.stage[field], self.prod[field], field)
        self.assertEqual(urlsplit(self.stage["issuer"]).hostname, self.stage["dns_host"])
        self.assertEqual(urlsplit(self.prod["issuer"]).hostname, self.prod["dns_host"])
        for flag in ("cross_environment_trust", "global_admin_impersonation", "shared_user_database",
                     "shared_signing_keys", "shared_cookie_scope", "shared_authorization"):
            self.assertIs(self.data[flag], False, flag)

    def test_cookies_are_host_only_and_independent(self):
        self.assertNotEqual(self.stage["cookie"]["name"], self.prod["cookie"]["name"])
        for env in (self.stage, self.prod):
            cookie = env["cookie"]
            self.assertIsNone(cookie["domain"], "No cookie Domain attr: host-only scope")
            self.assertTrue(cookie["http_only"] and cookie["secure"])
            self.assertEqual(cookie["same_site"], "Lax")
        # The new staging host uses the browser-enforced __Host- protection
        # against sibling-subdomain cookie planting. That prefix requires /.
        self.assertTrue(self.stage["cookie"]["name"].startswith("__Host-"))
        self.assertEqual(self.stage["cookie"]["path"], "/")
        self.assertEqual(self.prod["cookie"]["path"], "/api/identity")

    def test_issuer_urls_properly_scoped_and_https(self):
        for env in (self.stage, self.prod):
            url = urlsplit(env["issuer"])
            self.assertEqual(url.scheme, "https")
            self.assertEqual(url.username, None)
            self.assertEqual(url.password, None)
            self.assertNotIn(url.hostname, ("localhost", "127.0.0.1"))
            self.assertEqual(url.path, "")
            self.assertEqual(url.query, "")
        self.assertEqual(self.stage["issuer"], "https://id-staging.shadowops.dpdns.org")
        self.assertEqual(self.prod["issuer"], "https://id.shadowops.dpdns.org")

    def test_token_requires_explicit_issuer_audience_and_stable_subject(self):
        token = self.data["token_target"]
        self.assertEqual(token["algorithm"], "EdDSA")
        self.assertGreater(token["ttl_seconds"], 0)
        self.assertLessEqual(token["ttl_seconds"], 3600)
        self.assertGreaterEqual({"iss", "aud", "sub", "exp", "iat", "nbf"},
                                set(token["required_claims"]))
        self.assertEqual(token["public_keys_path"], "/api/identity/jwks")
        self.assertIn("opaque", token["subject_contract"])

    def test_cka_is_only_static_public_preview_before_idp(self):
        candidate = next(p for p in self.prod["consumers"] if p["audience"] == "cka-simulator")
        self.assertEqual(candidate["status"], "static-preview-only")
        self.assertTrue(self.data["production_policy"]["no_public_lab_auth_without_sso"])


if __name__ == "__main__":
    unittest.main()
