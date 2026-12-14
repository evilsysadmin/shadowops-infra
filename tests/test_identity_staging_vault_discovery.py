"""Read-only, synthetic A1 Vault discovery contracts."""
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location(
    "identity_vault_discovery_host", ROOT / "host/identity-staging-deploy.py")
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)

COMPARTMENT = "ocid1.compartment.oc1..fixturecompartment"
VAULT = "ocid1.vault.oc1.eu-frankfurt-1.fixturevaultidentifier"


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.sdk = Mock()
        self.signer = self.sdk.auth.signers.InstancePrincipalsSecurityTokenSigner.return_value
        self.signer.region = "eu-frankfurt-1"
        self.client = self.sdk.key_management.KmsVaultClient.return_value
        self.metadata = Mock(return_value={"displayName": "chess-studio-staging",
                                           "shape": "VM.Standard.A1.Flex",
                                           "compartmentId": COMPARTMENT})
        self.root = patch.object(host.os, "geteuid", return_value=0)
        self.root.start()
        self.addCleanup(self.root.stop)

    def vault(self, **kw):
        fields = dict(display_name="chess-studio-staging", lifecycle_state="ACTIVE",
                      id=VAULT, compartment_id=COMPARTMENT)
        fields.update(kw)
        return NS(**fields)

    def page(self, rows, token=None):
        return NS(data=rows, headers={"opc-next-page": token} if token else {})

    def discover(self):
        return host.discover_staging_vault(sdk=self.sdk, metadata=self.metadata)

    def test_exact_active_vault_across_pages(self):
        self.client.list_vaults.side_effect = [
            self.page([self.vault(display_name="production")], "page-two"),
            self.page([self.vault(lifecycle_state="DELETED"), self.vault()])]
        self.assertEqual(self.discover(), VAULT)
        self.assertEqual(self.client.list_vaults.call_count, 2)
        self.client.list_vaults.assert_any_call(COMPARTMENT, limit=100)
        self.client.list_vaults.assert_any_call(COMPARTMENT, limit=100, page="page-two")
        self.assertEqual(self.sdk.key_management.KmsVaultClient.call_args.kwargs["signer"], self.signer)
        self.sdk.secrets.SecretsClient.assert_not_called()

    def test_ambiguity_foreign_compartment_and_region_fail_closed(self):
        for rows in ([], [self.vault(), self.vault()],
                     [self.vault(compartment_id="foreign")],
                     [self.vault(id="ocid1.vault.oc1.other-region.fixturevaultidentifier")]):
            self.client.list_vaults.return_value = self.page(rows)
            with self.assertRaisesRegex(host.DeployError, "^Staging Vault discovery blocked$"):
                self.discover()

    def test_metadata_mismatch_blocks_before_oci(self):
        for key, value in (("displayName", "production"), ("shape", "VM.Standard.E2.1.Micro"),
                           ("compartmentId", "bad")):
            before = self.metadata.return_value.copy()
            self.metadata.return_value[key] = value
            with self.assertRaises(host.DeployError):
                self.discover()
            self.metadata.return_value = before
        self.sdk.auth.signers.InstancePrincipalsSecurityTokenSigner.assert_not_called()

    def test_provider_errors_redacted_and_pagination_bounded(self):
        self.client.list_vaults.side_effect = RuntimeError("private-provider-data")
        with self.assertRaisesRegex(host.DeployError, "^Staging Vault discovery blocked$"):
            self.discover()
        self.client.list_vaults.reset_mock(side_effect=True)
        self.client.list_vaults.return_value = self.page([], "repeated")
        with self.assertRaises(host.DeployError):
            self.discover()
        self.assertEqual(self.client.list_vaults.call_count, 2)

    def test_unprivileged_never_contacts_metadata(self):
        with patch.object(host.os, "geteuid", return_value=1000):
            with self.assertRaisesRegex(host.DeployError, "Root operator only"):
                self.discover()
        self.metadata.assert_not_called()


if __name__ == "__main__":
    unittest.main()
