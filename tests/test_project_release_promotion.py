import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_release_admission as admission
import project_release_promotion as promotion

A, B, C, D, X = (letter * 40 for letter in "abcdx")
X = "e" * 40
POLICY = admission.ReleasePolicy("evilsysadmin/example", "ci.yml",
    (("validate", frozenset({"Build"})),), "example-", 1000)

class Reader:
    def __init__(self):
        self.heads = [C, D]
        self.line = [A, B, C, D]
        self.green = [B, A]
        self.artifact_valid = True
        self.calls = []
    def run(self, sha):
        return {"head_sha": sha, "head_branch": "main", "event": "push",
                "status": "completed", "conclusion": "success", "id": 9,
                "head_repository": {"full_name": POLICY.repository}}
    def get(self, path):
        self.calls.append(path)
        if path.endswith("/commits/main"):
            return {"sha": self.heads.pop(0) if len(self.heads) > 1 else self.heads[0]}
        if "/compare/" in path:
            older, newer = path.split("/compare/")[1].split("...")
            if older not in self.line or newer not in self.line:
                return {"status": "diverged", "ahead_by": 1, "behind_by": 1,
                        "base_commit": {"sha": older}, "merge_base_commit": {"sha": A}}
            delta = self.line.index(newer) - self.line.index(older)
            return {"status": "ahead" if delta > 0 else "behind",
                    "ahead_by": max(0, delta), "behind_by": max(0, -delta),
                    "base_commit": {"sha": older},
                    "merge_base_commit": {"sha": older if delta > 0 else newer}}
        if "/runs?branch=main" in path:
            return {"workflow_runs": [self.run(sha) for sha in self.green]}
        if "/runs?head_sha=" in path:
            sha = path.split("head_sha=")[1].split("&")[0]
            self.selected = sha
            return {"workflow_runs": [self.run(sha)] if sha in self.green else []}
        if "/jobs?" in path:
            return {"jobs": [{"name": "validate", "status": "completed",
                    "conclusion": "success", "completed_at": "now",
                    "steps": [{"name": "Build", "status": "completed", "conclusion": "success"}]}]}
        if "/artifacts?" in path:
            return {"artifacts": [{"name": "example-" + self.selected, "id": 11,
                "expired": False, "size_in_bytes": 100, "digest": "sha256:" + "f"*64,
                "workflow_run": {"id": 9, "head_sha": self.selected if self.artifact_valid else A,
                                 "head_branch": "main"}}]}
        raise AssertionError(path)

class PromotionTests(unittest.TestCase):
    def test_green_candidate_survives_two_new_unvalidated_heads(self):
        r = Reader()
        plan = promotion.plan_promotion(r, POLICY, A)
        self.assertEqual(plan["source_sha"], B)
        self.assertEqual(plan["observed_head_sha"], C)
        self.assertEqual(plan["latest_head_sha"], D)
        self.assertEqual(plan["proof"]["artifact_id"], 11)
        self.assertFalse(plan["publish_authorized"])

    def test_nearest_green_ancestor_wins_not_run_order(self):
        r = Reader()
        r.green = [A, B, C]
        self.assertEqual(promotion.plan_promotion(r, POLICY, A)["source_sha"], C)

    def test_never_rollback_or_publish_current_canonical_again(self):
        r = Reader()
        self.assertEqual(promotion.plan_promotion(r, POLICY, B)["status"],
                         "no-forward-green-candidate")

    def test_foreign_lineage_and_rewrite_fail_closed(self):
        r = Reader()
        with self.assertRaises(admission.AdmissionError):
            promotion.plan_promotion(r, POLICY, X)
        r = Reader()
        r.heads = [C, A]
        with self.assertRaises(admission.AdmissionError):
            promotion.plan_promotion(r, POLICY, A)

    def test_invalid_artifact_provenance_never_falls_back(self):
        r = Reader()
        r.artifact_valid = False
        with self.assertRaisesRegex(admission.AdmissionError, "provenance"):
            promotion.plan_promotion(r, POLICY, A)

    def test_existing_exact_head_contract_still_rejects_advancing_main(self):
        r = Reader()
        r.green = [C]
        with self.assertRaisesRegex(admission.AdmissionError, "advanced"):
            admission.admit(r, C, POLICY)

    def test_reader_allowlist_is_repository_scoped(self):
        import re
        reader = promotion.PromotionReader(POLICY, private=False)
        regex = reader._allowed_route()
        prefix = "/repos/" + POLICY.repository
        self.assertIsNotNone(re.fullmatch(regex, prefix + "/compare/" + A + "..." + B))
        self.assertIsNotNone(re.fullmatch(regex, prefix + "/actions/workflows/ci.yml/runs?branch=main&event=push&status=success&per_page=20"))
        self.assertIsNone(re.fullmatch(regex, "/repos/evilsysadmin/other/compare/" + A + "..." + B))
        self.assertIsNone(re.fullmatch(regex, prefix + "/compare/main..." + B))
        self.assertIsNone(re.fullmatch(admission.GithubEvidenceReader(POLICY, private=False)._allowed_route(), prefix + "/compare/" + A + "..." + B))

if __name__ == "__main__":
    unittest.main()
