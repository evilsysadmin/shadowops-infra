"""Mocked Cloudflare custody observation; never mutate a real account."""
import pathlib
import sys
import unittest
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import cloudflare_control_plane as c
from shadowops_tls_policy import require_flat_hostname, validate_tunnel_ingress


class FakeCF:
    account = "test-account"

    def __init__(self, *, missing_zone=False, duplicate_dns=False, missing_tunnel=False,
                 missing_chess_pages=False, bad_branch=False):
        self.calls = []
        self.missing_zone = missing_zone
        self.duplicate_dns = duplicate_dns
        self.missing_tunnel = missing_tunnel
        self.missing_chess_pages = missing_chess_pages
        self.bad_branch = bad_branch

    def get(self, path, *, allow_missing=False):
        self.calls.append(path)
        if path.startswith("/zones?"):
            return 200, [] if self.missing_zone else [{"name": c.ZONE, "id": "test-zone"}]
        if path.startswith("/zones/test-zone/dns_records?"):
            host = parse_qs(urlparse(path).query)["name"][0]
            if host.startswith(("chess-studio-api.", "chess-studio-api-staging.")):
                return 200, [{"name": host, "type": "CNAME", "proxied": True, "content": "tunnel-test.cfargotunnel.com"}]
            if host.startswith(("staging.chess-studio.", "api-staging.chess-studio.")):
                row = {"name": host, "type": "CNAME", "proxied": True}
                return 200, [row, row] if self.duplicate_dns else [row]
            return 200, []
        if "/cfd_tunnel?" in path:
            return 200, [] if self.missing_tunnel else [{"name": c.TUNNEL, "id": "tunnel-test"}]
        if path.endswith("/cfd_tunnel/tunnel-test/configurations"):
            return 200, {"config": {"ingress": [
                {"hostname": "api-staging.chess-studio.shadowops.dpdns.org", "service": "http://127.0.0.1:4000", "originRequest": {}},
                {"hostname": "api.chess-studio.shadowops.dpdns.org", "service": "http://127.0.0.1:4100", "originRequest": {}},
                {"hostname": "ssh-chess-studio-staging.shadowops.dpdns.org", "service": "ssh://127.0.0.1:22", "originRequest": {}},
                {"hostname": "chess-studio-api.shadowops.dpdns.org", "service": "http://127.0.0.1:4100", "originRequest": {}},
                {"hostname": "chess-studio-api-staging.shadowops.dpdns.org", "service": "http://127.0.0.1:4000", "originRequest": {}},
                {"service": "http_status:404"}]}}
        if "/pages/projects/chess-studio-staging/domains/" in path:
            return 200, {"name": c.PROJECTS["chess-studio-staging"], "status": "active"}
        if path.endswith("/pages/projects/chess-studio-staging"):
            if self.missing_chess_pages:
                raise c.InventoryError("existing Pages project missing")
            return 200, {"name": "chess-studio-staging",
                         "production_branch": "dev" if self.bad_branch else "main"}
        if path.endswith("/pages/projects/chronicles-staging"):
            self.assert_missing_allowed(allow_missing)
            return 404, None
        raise AssertionError("Unexpected CF request " + path)

    def assert_missing_allowed(self, value):
        assert value is True


class CloudflareInventoryTests(unittest.TestCase):
    def test_inventory_workflow_uses_minimal_inputs_and_manual_live_guard(self):
        flow = (pathlib.Path(__file__).resolve().parents[1]
                / ".github/workflows/cloudflare-inventory.yml").read_text()
        contracts, live = flow.split("\n  inventory:\n", 1)

        def sparse_paths(block):
            return block.split("          sparse-checkout: |\n", 1)[1].split(
                "          sparse-checkout-cone-mode: false", 1)[0].split()

        self.assertEqual(sparse_paths(contracts), [
            "/scripts/cloudflare_control_plane.py",
            "/scripts/shadowops_tls_policy.py",
            "/tests/test_cloudflare_control_plane.py",
            "/.github/workflows/cloudflare-inventory.yml",
        ])
        self.assertEqual(sparse_paths(live), [
            "/scripts/cloudflare_control_plane.py",
            "/scripts/shadowops_tls_policy.py",
        ])
        self.assertIn("persist-credentials: false", contracts)
        self.assertIn("persist-credentials: false", live)
        self.assertNotIn("secrets.", contracts)
        self.assertIn("github.event_name == 'workflow_dispatch'", live)
        self.assertIn("github.ref == 'refs/heads/main'", live)
        self.assertIn("github.repository == 'evilsysadmin/shadowops-infra'", live)
        self.assertIn("group: cloudflare-inventory-${{ github.event_name == 'pull_request' && github.event.pull_request.number || github.run_id }}", flow)
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", flow)

    def test_existing_chess_resources_and_pending_chronicles(self):
        f = FakeCF()
        result = c.inspect(f)
        self.assertEqual(result["tunnel:chess-studio-staging"], "present")
        self.assertEqual(result["tunnel-config:recovery-ingress"], "exact-match")
        self.assertEqual(result["tunnel-config:other-options"], "none")
        self.assertEqual(result["tunnel-config:tls-hostname-policy"], "passed")
        for host in ("chess-studio-api", "chess-studio-api-staging"):
            self.assertEqual(result["tunnel-dns:" + host + "." + c.ZONE], "matches")
        self.assertEqual(result["pages:chess-studio-staging"], "active")
        self.assertEqual(result["pages:chronicles-staging"], "pending")
        self.assertEqual(result["dns:staging.chronicles.shadowops.dpdns.org"], "absent")
        self.assertEqual(len(f.calls), len(c.HOSTS) + len(c.PROJECTS) + 4)

    def test_extra_route_is_detected(self):
        class ExtraRoute(FakeCF):
            def get(self, path, *, allow_missing=False):
                status, result = super().get(path, allow_missing=allow_missing)
                if path.endswith("/cfd_tunnel/tunnel-test/configurations"):
                    result["config"]["ingress"].insert(0, {"hostname": "extra.shadowops.dpdns.org", "service": "http://127.0.0.1:9999"})
                return status, result
        self.assertEqual(c.inspect(ExtraRoute())["tunnel-config:recovery-ingress"], "different")

    def test_universal_ssl_depth_and_legacy_pairs(self):
        for host in ("chess-studio-api", "chess-studio-api-staging", "new-api"):
            require_flat_hostname(host + "." + c.ZONE)
        for host in ("api.new-game." + c.ZONE, "*." + c.ZONE,
                     "-invalid." + c.ZONE, "a" * 64 + "." + c.ZONE,
                     "extra.example", c.ZONE, "api." + c.ZONE + "."):
            with self.subTest(host=host), self.assertRaises(ValueError):
                require_flat_hostname(host)
        legacy = {"hostname": "api.chess-studio." + c.ZONE, "service": "http://127.0.0.1:4100"}
        deny = {"service": "http_status:404"}
        validate_tunnel_ingress([legacy, deny], allow_legacy_chess=True)
        for rules, allow in (([legacy, deny], False),
                             ([dict(legacy, service="http://127.0.0.1:4000"), deny], True),
                             ([legacy, legacy, deny], True),
                             ([legacy], True),
                             ([{"hostname": "api.new-game." + c.ZONE, "service": legacy["service"]}, deny], True)):
            with self.assertRaises(ValueError):
                validate_tunnel_ingress(rules, allow_legacy_chess=allow)

    def test_observed_nested_route_blocks_inventory(self):
        class NestedRoute(FakeCF):
            def get(self, path, *, allow_missing=False):
                status, result = super().get(path, allow_missing=allow_missing)
                if path.endswith("/cfd_tunnel/tunnel-test/configurations"):
                    result["config"]["ingress"].insert(0, {"hostname": "api.new-game." + c.ZONE, "service": "http://127.0.0.1:4000"})
                return status, result
        with self.assertRaises(c.InventoryError):
            c.inspect(NestedRoute())

    def test_fails_closed_on_ambiguous_or_invalid_resources(self):
        for change in (
            {"missing_zone": True}, {"duplicate_dns": True}, {"missing_tunnel": True},
            {"missing_chess_pages": True}, {"bad_branch": True},
        ):
            with self.subTest(change=change):
                with self.assertRaises(c.InventoryError):
                    c.inspect(FakeCF(**change))

    def test_no_control_plane_mutators(self):
        source = pathlib.Path(c.__file__).read_text()
        for operation in ('method="POST"', 'method="PUT"', 'method="PATCH"', 'method="DELETE"',
                          "terraform apply", "subprocess.run(", "gh secret", "ssh -i"):
            self.assertNotIn(operation, source)

    def test_missing_secret_cannot_authenticate(self):
        for env in ({}, {"CLOUDFLARE_API_TOKEN": "test"}, {"CLOUDFLARE_ACCOUNT_ID": "test"}):
            with self.assertRaises(c.InventoryError):
                c.CloudflareReadClient(env)


if __name__ == "__main__":
    unittest.main()
