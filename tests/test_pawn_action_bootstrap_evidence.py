"""Synthetic provenance evidence; no GitHub or Cloudflare requests."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pawn_action_bootstrap_evidence as evidence

SHA = "a" * 40


class BootstrapEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.run = {"id": 12, "head_sha": SHA, "head_branch": "main", "event": "workflow_dispatch",
                    "status": "completed", "conclusion": "success", "run_attempt": 1,
                    "actor": {"login": "evilsysadmin"}, "head_repository": {"full_name": evidence.REPO},
                    "path": ".github/workflows/" + evidence.WORKFLOW}
        self.jobs = [{"name": evidence.CONTRACTS, "status": "completed", "conclusion": "success"},
                     {"name": evidence.JOB, "status": "completed", "conclusion": "success",
                      "steps": [{"name": name, "status": "completed", "conclusion": "success"}
                                for name in evidence.STEPS]}]

    def reader(self, runs=None, jobs=None, count=None):
        runs = [self.run] if runs is None else runs
        jobs = self.jobs if jobs is None else jobs
        return Mock(get=Mock(side_effect=[{"total_count": len(runs) if count is None else count,
                                          "workflow_runs": runs},
                                         {"total_count": len(jobs), "jobs": jobs}]))

    def test_exact_bootstrap_and_mandatory_steps(self):
        self.assertEqual(evidence.verify(self.reader(), SHA), 12)
        for field in ("head_sha", "head_branch", "event", "conclusion", "run_attempt", "actor", "path", "head_repository"):
            run = deepcopy(self.run)
            run[field] = "untrusted"
            with self.assertRaises(evidence.EvidenceError):
                evidence.verify(self.reader(runs=[run]), SHA)
        for name in evidence.STEPS:
            jobs = deepcopy(self.jobs)
            next(step for step in jobs[1]["steps"] if step["name"] == name)["conclusion"] = "skipped"
            with self.assertRaises(evidence.EvidenceError):
                evidence.verify(self.reader(jobs=jobs), SHA)

    def test_duplicate_steps_and_incomplete_run_inventory_fail_closed(self):
        jobs = deepcopy(self.jobs)
        jobs[1]["steps"].append(deepcopy(jobs[1]["steps"][0]))
        with self.assertRaises(evidence.EvidenceError):
            evidence.verify(self.reader(jobs=jobs), SHA)
        with self.assertRaises(evidence.EvidenceError):
            evidence.verify(self.reader(count=101), SHA)

    def test_reader_refuses_unrelated_paths_and_missing_token(self):
        with self.assertRaises(evidence.EvidenceError):
            evidence.Reader("")
        with self.assertRaises(evidence.EvidenceError):
            evidence.Reader("fixture").get("/repos/other/project/actions/runs/1")
