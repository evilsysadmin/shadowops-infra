"""CI guard: the retired DNS mutator must never return as a workflow job."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
YAML = ROOT / ".github/workflows/bridgesquad-dns-quarantine.yml"
MODULE = ROOT / "scripts/bridgesquad_dns_quarantine.py"
WATCHDOG = ROOT / "scripts/bridgesquad_alias_watchdog.py"


class BridgeSquadDNSQuarantineWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code = YAML.read_text(encoding="utf-8")
        cls.script = MODULE.read_text(encoding="utf-8")
        cls.watchdog = WATCHDOG.read_text(encoding="utf-8")

    def test_offline_security_contracts_are_retained(self):
        for command in (
            "node --test tests/bridgesquad-identity-gate.test.mjs",
            "test_bridgesquad_dns_quarantine.py",
            "test_bridgesquad_alias_bootstrap.py",
            "test_bridgesquad_alias_watchdog.py",
            "test_bridgesquad_alias_watchdog_workflow.py",
            "test_bridgesquad_production_proof_bind.py",
            "test_bridgesquad_dns_quarantine_workflow.py",
        ):
            self.assertIn(command, self.code)
        self.assertIn("permissions:\n  contents: read", self.code)
        self.assertIn("format('bridgesquad-dns-contracts-pr-{0}', github.event.pull_request.number)", self.code)

    def test_historical_dns_mutation_job_and_credentials_are_absent(self):
        # The one-time cutover completed on 2026-11-19. No disabled
        # credential-bearing job remains to be accidentally re-enabled.
        self.assertEqual(["contracts"], [
            line.strip().removesuffix(":")
            for line in self.code.split("jobs:\n", 1)[1].splitlines()
            if line.startswith("  ") and not line.startswith("   ") and line.endswith(":")
        ])
        for forbidden in ("secrets.", "environment:", "CLOUDFLARE_API_TOKEN",
                          "CLOUDFLARE_ACCOUNT_ID", "continue-on-error",
                          "scripts/bridgesquad_dns_quarantine.py attach",
                          "scripts/bridgesquad_dns_quarantine.py preflight",
                          "scripts/bridgesquad_dns_quarantine.py audit"):
            self.assertNotIn(forbidden, self.code)

    def test_source_has_only_scoped_cloudflare_writes(self):
        self.assertIn('is_domain = method == "POST"', self.script)
        self.assertIn('is_dns = (method == "POST"', self.script)
        self.assertIn('"proxied": True, "ttl": 1', self.script)
        self.assertIn('raise QuarantineError("Noncanonical Cloudflare mutation denied")', self.script)
        for forbidden in ("wrangler pages deploy", "/pages/deployments", "gh api", "OCI_PRIVATE_KEY",
                          'method="PUT"', 'method="PATCH"', 'method="DELETE"'):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden.lower(), self.script.lower())

    def test_watchdog_remains_active_when_dns_becomes_present(self):
        self.assertIn("quarantine.audit(client, guest=probe", self.watchdog)
        self.assertIn("bootstrap.postflight(client, sha, status=probe)", self.watchdog)
        self.assertIn('if inventory["domain"] == "present" and inventory["dns"] == "present"', self.watchdog)
        self.assertIn("NoRedirect", self.script)
        self.assertIn("socket.getaddrinfo(HOST, 443", self.script)


if __name__ == "__main__":
    unittest.main()
