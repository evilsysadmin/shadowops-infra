from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pawn_action_prebind_recovery as p
from pawn_action_source_admission import AdmissionError

OLD, NEW, SOURCE = "a"*40, "b"*40, "c"*40


def lineage(**overrides):
    return {"status": "ahead", "ahead_by": 1, "behind_by": 0,
            "base_commit": {"sha": OLD}, "merge_base_commit": {"sha": OLD},
            **overrides}


class RecoveryTests(unittest.TestCase):
    def test_exact_original_source_on_fresh_reviewed_revision(self):
        reader = Mock(side_effect=[{"sha": NEW}, lineage(), {"sha": NEW}])
        source = Mock()
        with patch.object(p, "admit") as admit:
            self.assertEqual(p.plan(reader, source, reviewed=OLD, source_sha=SOURCE), NEW)
        admit.assert_called_once_with(source, SOURCE, allow_ancestor=True)

    def test_same_revision_does_not_retry(self):
        with patch.object(p, "admit") as admit:
            self.assertIsNone(p.plan(Mock(return_value={"sha": OLD}), Mock(),
                                     reviewed=OLD, source_sha=SOURCE))
        admit.assert_not_called()

    def test_unrelated_or_moving_revision_and_missing_ci_fail_closed(self):
        for evidence in (lineage(status="diverged"), lineage(behind_by=1),
                         lineage(merge_base_commit={"sha": NEW})):
            with patch.object(p, "admit") as admit, self.assertRaises(AdmissionError):
                p.plan(Mock(side_effect=[{"sha": NEW}, evidence]), Mock(),
                       reviewed=OLD, source_sha=SOURCE)
            admit.assert_not_called()
        with patch.object(p, "admit"), self.assertRaises(AdmissionError):
            p.plan(Mock(side_effect=[{"sha": NEW}, lineage(), {"sha": "d"*40}]),
                   Mock(), reviewed=OLD, source_sha=SOURCE)
        with patch.object(p, "admit", side_effect=AdmissionError("not green")), self.assertRaises(AdmissionError):
            p.plan(Mock(side_effect=[{"sha": NEW}, lineage()]), Mock(),
                   reviewed=OLD, source_sha=SOURCE)

    def test_workflow_bounded_prebinding_recovery_contract(self):
        text = (Path(__file__).resolve().parents[1] / ".github/workflows/pawn-action-private-release.yml").read_text()
        self.assertIn("steps.bind_release.outcome == 'skipped'", text)
        self.assertIn("steps.review_before_binding.outcome == 'failure'", text)
        self.assertIn("steps.review_before_upload.outcome == 'failure'", text)
        self.assertIn("inputs.recovery_attempt == false", text)
        self.assertIn("github.run_attempt == 1", text)
        self.assertIn("-F recovery_attempt=true", text)
        recovery = text.split("  recover-prebinding:", 1)[1].split("  refresh-worker:", 1)[0]
        self.assertIn("actions: write", recovery)
        self.assertNotIn("CLOUDFLARE_", recovery)
        self.assertNotIn("schedule:", recovery)
