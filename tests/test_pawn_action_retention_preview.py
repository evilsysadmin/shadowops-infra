import hashlib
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
from test_pawn_action_private_r2_publish import FakeS3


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
        objects = {}
        for row in chain:
            for file in row["files"]:
                payload = file["key"].encode().ljust(file["bytes"], b"x")
                self.assertEqual(len(payload), file["bytes"])
                file["sha256"] = hashlib.sha256(payload).hexdigest()
                objects[file["key"]] = payload
        client = FakeS3(objects)
        return chain, existing, entries, {**opts, "reader": Mock(), "source_reader": Source(), "client": client}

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
        checked = [chain[4], chain[3], chain[2], chain[0]]
        self.assertEqual(set(opts["client"].reads), {f["key"] for row in checked for f in row["files"]})
        self.assertEqual(result["objectContentReadback"]["releases"], [row["release"] for row in checked])
        self.assertEqual(result["objectContentReadback"]["objects"], 16)
        self.assertEqual(result["objectContentReadback"]["bytes"], 1600)
        self.assertEqual(opts["client"].puts, [])
        self.assertFalse(result["deletionAuthorized"])
        self.assertEqual(result["writes"], 0)

    def test_same_size_corruption_of_rollback_or_retire_blocks_proposal(self):
        for index in (4, 3, 2, 0):
            chain, existing, entries, opts = self.options()
            key = chain[index]["files"][0]["key"]
            opts["client"].objects[key] = b"z" * existing[key]
            with self.subTest(index=index), patch.object(pub, "MAX_BYTES", 2500), patch.object(p, "discover", return_value=chain):
                with self.assertRaises(AdmissionError):
                    p.diagnose(existing, entries, **opts)
            self.assertEqual(opts["client"].puts, [])

    def test_missing_object_during_readback_blocks_proposal(self):
        chain, existing, entries, opts = self.options()
        del opts["client"].objects[chain[3]["files"][0]["key"]]
        with patch.object(pub, "MAX_BYTES", 2500), patch.object(p, "discover", return_value=chain):
            with self.assertRaises(AdmissionError):
                p.diagnose(existing, entries, **opts)

    def test_readback_budget_is_checked_before_get(self):
        chain, _, _, opts = self.options()
        with patch.object(pub, "MAX_BYTES", 399):
            with self.assertRaises(AdmissionError):
                p.verify_selected_bytes(opts["client"], chain, [chain[0]["release"]])
        self.assertEqual(opts["client"].reads, [])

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


    def test_proactive_cleanup_authenticates_active_rollback_and_old_releases(self):
        chain, existing, _, opts = self.options()
        options = {k: opts[k] for k in ("anchor", "reader", "source_reader", "client")}
        with patch.object(p, "discover", return_value=chain):
            result = p.diagnose_cleanup(existing, **options)
        self.assertEqual(result["suggestedRetireReleases"], [r["release"] for r in chain[:3]])
        self.assertEqual(result["objectContentReadback"]["objects"], 20)
        self.assertFalse(result["deletionAuthorized"])
        self.assertEqual(opts["client"].puts, [])

    def test_proactive_cleanup_missing_rollback_receipt_or_corrupt_bytes(self):
        chain, existing, _, opts = self.options()
        options = {k: opts[k] for k in ("anchor", "reader", "source_reader", "client")}
        with patch.object(p, "discover", return_value=[chain[-1]]):
            self.assertEqual(p.diagnose_cleanup(existing, **options)["status"], "manual-review-required")
        key = chain[-2]["files"][0]["key"]
        opts["client"].objects[key] = b"z" * existing[key]
        with patch.object(p, "discover", return_value=chain), self.assertRaises(AdmissionError):
            p.diagnose_cleanup(existing, **options)
