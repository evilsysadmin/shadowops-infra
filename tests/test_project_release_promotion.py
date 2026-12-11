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

class PinnedReader(Reader):
    def __init__(self):
        super().__init__()
        self.created = "2026-12-10T12:00:00Z"
        self.run_path = ".github/workflows/ci.yml"
    def get(self, path):
        if path.endswith("/actions/runs/9"):
            return {**self.run(B), "path": self.run_path, "created_at": self.created}
        return super().get(path)

class PinnedPromotionTests(unittest.TestCase):
    def setUp(self):
        from datetime import datetime, timezone
        self.reader = PinnedReader()
        self.plan = promotion.plan_promotion(self.reader, POLICY, A)
        self.now = datetime(2026, 12, 10, 13, tzinfo=timezone.utc)

    def verify(self, canonical=lambda: A):
        return promotion.revalidate_promotion(self.reader, POLICY, self.plan,
                                             canonical, now=self.now)

    def test_pinned_candidate_valid_after_head_advances(self):
        receipt = self.verify()
        self.assertEqual(receipt["source_sha"], B)
        self.assertEqual(receipt["observed_head_sha"], D)
        self.assertEqual(receipt["proof"], self.plan["proof"])
        self.assertFalse(receipt["publish_authorized"])

    def test_newer_canonical_prevents_rollback(self):
        with self.assertRaisesRegex(admission.AdmissionError, "Canonical release changed"):
            self.verify(lambda: C)
        snapshots = iter([A, C])
        with self.assertRaisesRegex(admission.AdmissionError, "during revalidation"):
            self.verify(lambda: next(snapshots))

    def test_pinned_proof_cannot_be_substituted(self):
        self.plan["proof"]["artifact_id"] = 99
        with self.assertRaisesRegex(admission.AdmissionError, "proof changed"):
            self.verify()

    def test_reject_stale_future_or_missing_run_timestamp(self):
        for timestamp in ("2026-12-07T12:00:00Z", "2026-12-11T12:00:00Z", None):
            self.reader.created = timestamp
            with self.subTest(timestamp=timestamp):
                with self.assertRaisesRegex(admission.AdmissionError, "age"):
                    self.verify()

    def test_wrong_workflow_path_fails_closed(self):
        self.reader.run_path = ".github/workflows/other.yml"
        with self.assertRaisesRegex(admission.AdmissionError, "provenance changed"):
            self.verify()

    def test_pinned_run_reader_route(self):
        import re
        reader = promotion.PromotionReader(POLICY, private=False)
        self.assertIsNotNone(re.fullmatch(reader._allowed_route(),
            "/repos/evilsysadmin/example/actions/runs/9"))
        self.assertIsNone(re.fullmatch(reader._allowed_route(),
            "/repos/evilsysadmin/other/actions/runs/9"))

class PromotionPinTests(unittest.TestCase):
    UUID = "55555555-5555-4555-8555-555555555555"

    def setUp(self):
        import tempfile
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "pin.json"
        self.plan = promotion.plan_promotion(Reader(), POLICY, A)
        self.digest = self.plan["proof"]["artifact_digest"]

    def test_roundtrip_is_read_only_and_write_once(self):
        pin = promotion.write_pin(self.path, POLICY, self.plan, self.UUID)
        self.assertEqual(promotion.load_pin(self.path, POLICY, B, self.digest), pin)
        self.assertEqual(pin["repository"], POLICY.repository)
        self.assertEqual(pin["canonical_deployment_id"], self.UUID)
        self.assertFalse(pin["plan"]["publish_authorized"])
        original = self.path.read_bytes()
        with self.assertRaises(admission.AdmissionError):
            promotion.write_pin(self.path, POLICY, self.plan, self.UUID)
        self.assertEqual(self.path.read_bytes(), original)

    def test_rejects_foreign_policy_substituted_package_and_unsafe_paths(self):
        promotion.write_pin(self.path, POLICY, self.plan, self.UUID)
        other = admission.ReleasePolicy("evilsysadmin/other", "ci.yml",
            POLICY.jobs, POLICY.artifact_prefix, POLICY.max_zip)
        for policy, sha, digest in ((other, B, self.digest), (POLICY, C, self.digest),
                                    (POLICY, B, "sha256:"+"e"*64)):
            with self.assertRaises(admission.AdmissionError):
                promotion.load_pin(self.path, policy, sha, digest)
        link = self.path.with_name("linked.json")
        link.symlink_to(self.path)
        with self.assertRaises(admission.AdmissionError):
            promotion.load_pin(link, POLICY, B, self.digest)
        with self.assertRaises(admission.AdmissionError):
            promotion.write_pin(link, POLICY, self.plan, self.UUID)
        with self.assertRaises(admission.AdmissionError):
            promotion.load_pin(self.path.parent, POLICY, B, self.digest)

    def test_rejects_duplicate_oversized_and_noncanonical_pin_fields(self):
        import copy
        import json
        pin = promotion.write_pin(self.path, POLICY, self.plan, self.UUID)
        variants = []
        for field, value in (("schema_version", True), ("canonical_deployment_id", "alias"),
                             ("workflow", "other.yml"), ("repository", "evilsysadmin/other")):
            variants.append({**pin, field: value})
        for field, value in (("publish_authorized", True), ("archive", "verified"),
                             ("source_sha", A), ("latest_head_sha", None)):
            variant = copy.deepcopy(pin)
            variant["plan"][field] = value
            variants.append(variant)
        for field, value in (("run_id", True), ("artifact_id", 0), ("artifact_name", "foreign"),
                             ("artifact_digest", "bad")):
            variant = copy.deepcopy(pin)
            variant["plan"]["proof"][field] = value
            variants.append(variant)
        for variant in variants:
            self.path.write_text(json.dumps(variant))
            with self.assertRaises(admission.AdmissionError):
                promotion.load_pin(self.path, POLICY, B, self.digest)
        for raw in (b"x" * (promotion.MAX_PIN_BYTES + 1),
                    ('{"schema_version":1,' + json.dumps(pin)[1:]).encode()):
            self.path.write_bytes(raw)
            with self.assertRaises(admission.AdmissionError):
                promotion.load_pin(self.path, POLICY, B, self.digest)


if __name__ == "__main__":
    unittest.main()
