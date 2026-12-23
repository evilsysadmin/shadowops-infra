"""Synthetic Vault reconciliation tests: no network or private values in output."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from test_radar_identity_vault import Fake, key
import identity_staging_pawn_custody as custody


class PawnCustodyTests(unittest.TestCase):
    def run_custody(self, fake):
        return custody.reconcile(fake.sdk, {}, "vault", "compartment", sleep=lambda _: None)

    def test_create_once_preserves_all_existing_values_and_is_noop_afterwards(self):
        fake = Fake()
        before = deepcopy(fake.bundle)
        with patch("identity_staging_bundle.random32", return_value=key(8)):
            self.assertEqual(self.run_custody(fake), {"status": "present", "changed": True})
            self.assertEqual(self.run_custody(fake), {"status": "present", "changed": False})
        before["consumers"]["pawn-action"] = "soc1_" + key(8)
        self.assertEqual(fake.bundle, before)
        self.assertEqual(len(fake.writes), 1)

    def test_ambiguous_or_changing_custody_never_writes(self):
        for mutate in (lambda f: f.rows.clear(), lambda f: f.rows.append(f.rows[0]),
                       lambda f: setattr(f, "change_on_read", True),
                       lambda f: f.bundle.update(environment="production")):
            fake = Fake()
            mutate(fake)
            with self.assertRaises(ValueError):
                self.run_custody(fake)
            self.assertEqual(fake.writes, [])

    def test_unknown_write_outcome_does_not_retry(self):
        fake = Fake()
        fake.reject_update = True
        with self.assertRaises(RuntimeError):
            self.run_custody(fake)
        self.assertEqual(len(fake.writes), 1)

    def test_readback_mismatch_stops_without_another_write(self):
        fake = Fake()
        original = fake.update_secret
        def alter(*args, **kwargs):
            original(*args, **kwargs)
            fake.bundle["consumers"].pop("pawn-action")
        fake.update_secret = alter
        with self.assertRaises(custody.CustodyBlocked):
            self.run_custody(fake)
        self.assertEqual(len(fake.writes), 1)

    def test_workflow_fences_staging_custody_without_cloudflare_capability(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/identity-staging-operations.yml").read_text()
        section = workflow.split("  pawn-action-custody:", 1)[1].split("  provision:", 1)[0]
        self.assertIn("inputs.action == 'pawn-action-custody'", section)
        self.assertIn("github.ref == 'refs/heads/main'", section)
        self.assertIn("github.repository == 'evilsysadmin/shadowops-infra'", section)
        self.assertIn("group: shadowops-oci-host-operations", section)
        self.assertIn("identity_staging_pawn_custody.py reconcile", section)
        self.assertNotIn("CLOUDFLARE", section)


if __name__ == "__main__":
    unittest.main()
