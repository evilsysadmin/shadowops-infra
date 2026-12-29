"""Exact reviewed-layout Tactical admission: no partial shard fallback."""
import copy
import re
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_release_admission as shared


class TacticalShardedAdmissionTests(unittest.TestCase):
    SHA = "a" * 40
    REPO = "evilsysadmin/tactical-shadowops"

    def setUp(self):
        self.policy = shared.profile_policy("protected-web-v1", self.REPO,
                                            "tactical-staging", 30 * 1024 * 1024)
        self.run = {"id": 42, "head_sha": self.SHA, "head_branch": "main", "event": "push",
                    "status": "completed", "conclusion": "success",
                    "head_repository": {"full_name": self.REPO}}
        self.artifact = {"id": 17, "name": self.policy.artifact_prefix + self.SHA,
                         "expired": False, "size_in_bytes": 1000, "digest": "sha256:" + "b"*64,
                         "workflow_run": {"id": 42, "head_sha": self.SHA, "head_branch": "main"}}

    def jobs(self, layout):
        return [{"name": name, "status": "completed", "conclusion": "success",
                 "completed_at": "2026-12-24T00:00:00Z",
                 "steps": [{"name": step, "status": "completed", "conclusion": "success"}
                           for step in sorted(steps)]} for name, steps in layout]

    def admit(self, jobs, *, run=None, artifact=None):
        run = self.run if run is None else run
        artifact = self.artifact if artifact is None else artifact
        route = shared.GithubEvidenceReader(self.policy, private=False)._allowed_route()
        parent = self
        class Reader:
            def get(self, path):
                if not re.fullmatch(route, path):
                    raise AssertionError(path)
                if path.endswith("/commits/main"):
                    return {"sha": parent.SHA}
                if "/workflows/" in path:
                    return {"workflow_runs": [run]}
                if path.endswith("/jobs?per_page=100"):
                    return {"jobs": jobs}
                if path.endswith("/artifacts?per_page=100"):
                    return {"artifacts": [artifact]}
                raise AssertionError(path)
        return shared.admit(Reader(), self.SHA, self.policy)

    def test_exact_seven_jobs_and_strict_provenance(self):
        self.assertEqual([name for name, _ in self.policy.jobs],
                         ["prepare", "browser (field)", "browser (stock)", "browser (scenarios)",
                          "browser (maps)", "browser (contracts)", "validate"])
        self.assertTrue(self.policy.require_head_repository and self.policy.require_artifact_run)
        self.assertEqual(self.admit(self.jobs(self.policy.jobs))["artifact_id"], 17)
        for kwargs in (
            {"run": {**self.run, "event": "pull_request"}},
            {"run": {**self.run, "head_repository": {"full_name": "other/tactical-shadowops"}}},
            {"artifact": {**self.artifact, "workflow_run": {"id": 43, "head_sha": self.SHA, "head_branch": "main"}}},
            {"artifact": {**self.artifact, "name": "tactical-browser-dist-" + self.SHA}},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(shared.AdmissionError):
                self.admit(self.jobs(self.policy.jobs), **kwargs)

    def test_every_required_sharded_step_must_succeed(self):
        good = self.jobs(self.policy.jobs)
        for i, job in enumerate(good):
            for j, step in enumerate(job["steps"]):
                broken = copy.deepcopy(good)
                broken[i]["steps"][j]["conclusion"] = "skipped"
                with self.subTest(job=job["name"], step=step["name"]), self.assertRaisesRegex(
                        shared.AdmissionError, "Required source CI step skipped"):
                    self.admit(broken)
            broken = copy.deepcopy(good)
            broken[i]["conclusion"] = "cancelled"
            with self.subTest(job=job["name"]), self.assertRaises(shared.AdmissionError):
                self.admit(broken)

    def test_partial_duplicate_mixed_or_expanded_layout_never_falls_back(self):
        good = self.jobs(self.policy.jobs)
        legacy = self.jobs(self.policy.legacy_jobs)
        previous = self.jobs(self.policy.transition_jobs[0])
        for bad in (good[:-1], good[1:], good[:1]+good[2:],
                    previous+[good[-2]], previous+[good[-3]],
                    good+[good[0]], good+[{"name": "browser (unexpected)"}],
                    legacy+[good[0]], legacy+[good[1]], [good[-1]]):
            with self.subTest(names=[j["name"] for j in bad]), self.assertRaises(shared.AdmissionError):
                self.admit(bad)

    def test_exact_complete_three_shard_run_can_finish_queued_promotion(self):
        previous = self.jobs(self.policy.transition_jobs[0])
        self.assertEqual(self.admit(previous)["artifact_id"], 17)
        previous[1]["steps"] = [s for s in previous[1]["steps"] if s["name"] != "Browser smoke"]
        with self.assertRaises(shared.AdmissionError):
            self.admit(previous)

    def test_exact_complete_legacy_run_can_finish_queued_promotion(self):
        legacy = self.jobs(self.policy.legacy_jobs)
        self.assertEqual(self.admit(legacy)["artifact_id"], 17)
        legacy[0]["steps"] = [s for s in legacy[0]["steps"] if s["name"] != "Browser smoke"]
        with self.assertRaises(shared.AdmissionError):
            self.admit(legacy)

    def test_no_other_game_gets_tactical_transition_profile(self):
        for repository, namespace in (("evilsysadmin/other", "tactical-staging"),
                                      (self.REPO, "other-staging"),
                                      ("evilsysadmin/other", "other-staging")):
            other = shared.profile_policy("protected-web-v1", repository, namespace, 1000)
            self.assertFalse(other.legacy_jobs)
            self.assertFalse(other.transition_jobs)
            self.assertEqual(other.jobs, (("validate", shared.PROTECTED_WEB_STEPS),))
