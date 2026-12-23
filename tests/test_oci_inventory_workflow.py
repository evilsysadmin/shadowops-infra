"""Static contract for the first credential-backed OCI read-only verification."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]

class TestTrustedOCIInventoryWorkflow(unittest.TestCase):
    def test_live_run_only_from_protected_main_events(self):
        text = (ROOT / ".github/workflows/oci-inventory.yml").read_text()
        self.assertIn("if: (github.event_name == 'workflow_dispatch' || github.event_name == 'push')", text)
        self.assertIn("github.ref == 'refs/heads/main'", text)
        self.assertIn("github.repository == 'evilsysadmin/shadowops-infra'", text)
        self.assertIn("needs: contracts", text)
        self.assertIn("paths:", text)
        self.assertIn("run: python scripts/oci_control_plane.py inventory", text)
        self.assertIn("permissions:\n  contents: read", text)
        self.assertNotIn("pull_request_target", text)
        self.assertNotIn("issues:", text)

    def test_full_oci_suite_has_one_owner_and_probes_use_narrow_contracts(self):
        workflows = ROOT / ".github/workflows"
        owner = (workflows / "oci-inventory.yml").read_text()
        host = (workflows / "oci-host-probe.yml").read_text()
        ports = (workflows / "oci-chronicles-ports.yml").read_text()
        suite = "-p 'test_oci_*.py'"
        self.assertIn(suite, owner)
        self.assertNotIn(suite, host)
        self.assertNotIn(suite, ports)
        self.assertIn("-p 'test_oci_host_probe.py'", host)
        self.assertIn("-p 'test_oci_probe_admission.py'", host)
        self.assertIn("-p 'test_oci_chronicles_ports_probe.py'", ports)
        # Shared-suite owner must rerun when a consumer workflow changes.
        for path in ("oci-host-probe.yml", "oci-chronicles-ports.yml",
                     "test_oci_inventory_workflow.py"):
            self.assertIn(path, owner)

    def test_shared_sdk_pilot_preserves_the_read_only_boundary(self):
        workflow = (ROOT / ".github/workflows/oci-inventory.yml").read_text()
        contracts, live = workflow.split("\n  inventory:\n", 1)
        action = (ROOT / ".github/actions/setup-oci-sdk/action.yml").read_text()
        requirements = (ROOT / ".github/actions/setup-oci-sdk/requirements.txt").read_text()
        self.assertRegex(requirements, r"^oci==[0-9]+\.[0-9]+\.[0-9]+\n$")
        self.assertEqual(contracts.count("      - '.github/actions/setup-oci-sdk/**'"), 2)
        self.assertNotIn("uses: ./.github/actions/setup-oci-sdk", contracts)
        self.assertIn("uses: ./.github/actions/setup-oci-sdk", live)
        self.assertNotIn("pip install", live)
        self.assertIn("cache: pip", action)
        self.assertIn("cache-dependency-path: .github/actions/setup-oci-sdk/requirements.txt", action)
        self.assertIn('python -m pip install --disable-pip-version-check -r "$requirements"', action)
        self.assertIn('import oci; print(oci.__version__)', action)
        self.assertIn('[[ "oci==$installed" == "$pin" ]]', action)
        self.assertNotIn("secrets.", action)
        self.assertNotIn("OCI_PRIVATE_KEY", action)

    def test_read_only_host_probes_share_sdk_without_expanding_live_triggers(self):
        for name, job in (("oci-host-probe.yml", "probe"),
                          ("oci-chronicles-ports.yml", "ports")):
            with self.subTest(workflow=name):
                text = (ROOT / ".github/workflows" / name).read_text()
                contracts, live = text.split("\n  " + job + ":\n", 1)
                self.assertEqual(contracts.count("      - '.github/actions/setup-oci-sdk/**'"), 2)
                self.assertNotIn("uses: ./.github/actions/setup-oci-sdk", contracts)
                self.assertEqual(live.count("uses: ./.github/actions/setup-oci-sdk"), 1)
                self.assertNotIn("pip install", live)
                self.assertIn("if: github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' && github.repository == 'evilsysadmin/shadowops-infra'", live)
                self.assertIn("group: shadowops-oci-host-operations", live)
                self.assertIn("cancel-in-progress: false", live)

    def test_read_only_audit_and_vault_locator_share_sdk_without_wider_admission(self):
        workflows = ROOT / ".github/workflows"
        audit = (workflows / "snooker-atlas-release-audit.yml").read_text()
        contracts, live = audit.split("\n  oci:\n", 1)
        self.assertIn("'.github/actions/setup-oci-sdk/**'", contracts.split("  push:", 1)[0])
        self.assertNotIn("uses: ./.github/actions/setup-oci-sdk", contracts)
        self.assertIn("github.event_name != 'pull_request'", live)
        self.assertIn("github.ref == 'refs/heads/main'", live)
        self.assertIn("needs: contracts", live)
        self.assertIn("environment:\n      name: staging", live)
        self.assertIn("permissions:\n      contents: read", live)
        vault = (workflows / "staging-vault-locator.yml").read_text()
        self.assertIn("on:\n  workflow_dispatch:", vault)
        self.assertNotIn("pull_request:", vault)
        self.assertNotIn("push:", vault)
        self.assertIn("github.ref == 'refs/heads/main'", vault)
        self.assertIn("environment: staging", vault)
        self.assertIn("retention-days: 1", vault)
        for text in (live, vault):
            self.assertIn("github.repository == 'evilsysadmin/shadowops-infra'", text)
            self.assertEqual(text.count("uses: ./.github/actions/setup-oci-sdk"), 1)
            self.assertNotIn("pip install", text)

    def test_no_host_mutation_or_secret_output(self):
        workflow = (ROOT / ".github/workflows/oci-inventory.yml").read_text()
        for forbidden in ("sudo ", "terraform apply", "gh secret set", "docker compose up",
                          "oci_host_probe.py run", "printenv", "env | sort"):
            self.assertNotIn(forbidden, workflow)

if __name__ == "__main__":
    unittest.main()
