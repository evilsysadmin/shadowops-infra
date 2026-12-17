from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pawn_action_retention_preview as p
import pawn_action_receipt_provenance as provenance
import pawn_action_private_r2_publish as pub
from pawn_action_source_admission import AdmissionError
from test_pawn_action_retention_selection import fixture


class Source:
    def get(self, path):
        pair = path.split("/compare/")[1].split("?")[0]
        old, new = pair.split("...")
        return {"status": "ahead", "ahead_by": 1, "behind_by": 0,
                "base_commit": {"sha": old}, "merge_base_commit": {"sha": old}}


class PreviewTests(unittest.TestCase):
    def options(self):
        chain, existing, entries, opts = fixture()
        opts.pop("receipts")
        return chain, existing, entries, {**opts, "reader": Mock(), "source_reader": Source()}

    def test_capacity_ok_needs_no_history(self):
        chain, existing, entries, opts = self.options()
        with patch.object(p, "discover") as discover:
            result = p.diagnose(existing, entries, **opts)
        discover.assert_not_called()
        self.assertEqual(result["status"], "capacity-ok")
        self.assertFalse(result["deletionAuthorized"])

    def test_pressure_without_active_receipt_remains_manual(self):
        chain, existing, entries, opts = self.options()
        with patch.object(pub, "MAX_BYTES", 2500), patch.object(p, "discover", return_value=chain[:-1]):
            result = p.diagnose(existing, entries, **opts)
        self.assertEqual(result["status"], "manual-review-required")
        self.assertEqual(result["suggestedRetireReleases"], [])

    def test_verified_chain_suggests_only_evidenced_retirement(self):
        chain, existing, entries, opts = self.options()
        with patch.object(pub, "MAX_BYTES", 2500), patch.object(p, "discover", return_value=chain):
            result = p.diagnose(existing, entries, **opts)
        self.assertEqual(result["suggestedRetireReleases"], [chain[0]["release"]])
        self.assertEqual(result["verifiedChainLength"], 5)
        self.assertFalse(result["deletionAuthorized"])
        self.assertEqual(result["writes"], 0)

    def test_divergence_and_live_anchor_mismatch_block(self):
        chain, existing, entries, opts = self.options()
        with patch.object(pub, "MAX_BYTES", 2500), patch.object(p, "discover", return_value=chain):
            with self.assertRaises(AdmissionError):
                p.diagnose(existing, entries, **{**opts, "source_reader": Mock(get=Mock(return_value={"status": "diverged"}))})
            with self.assertRaises(AdmissionError):
                p.diagnose(existing, entries, **{**opts, "anchor": {**opts["anchor"], "deploymentId": "changed"}})

    def test_discovery_ignores_no_artifact_and_expired_receipts(self):
        runs = [{"id": i, "run_attempt": 1} for i in (1, 2, 3)]
        reader = Mock()
        reader.get.side_effect = [
            {"workflow_runs": runs},
            {"total_count": 0, "artifacts": []},
            {"total_count": 1, "artifacts": [{"name": "pawn-action-release-receipt-2-1", "id": 20, "expired": True}]},
            {"total_count": 1, "artifacts": [{"name": "pawn-action-release-receipt-3-1", "id": 30, "expired": False}]},
        ]
        with patch.object(provenance, "run_identity"), patch.object(provenance, "read_receipt", return_value={"verified": True}) as read:
            self.assertEqual(p.discover(reader), [{"verified": True}])
        read.assert_called_once_with(reader, 3, 1, 30)
