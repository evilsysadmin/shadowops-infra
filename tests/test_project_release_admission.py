import hashlib
import tempfile
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_release_admission as shared
import tactical_source_admission as tactical
import bridgesquad_source_admission as bridge


class SharedPolicyTests(unittest.TestCase):
    def test_archive_byte_integrity_and_bounds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "candidate.zip"
            data = b"immutable test bytes"
            path.write_bytes(data)
            digest = "sha256:" + hashlib.sha256(data).hexdigest()
            self.assertEqual(shared.verified_archive_bytes(path, digest, len(data)), data)
            for bad_digest, budget in ((None, len(data)), ("sha256:" + "0"*64, len(data)),
                                       (digest, len(data)-1), (digest, True),
                                       (digest, 50*1024*1024+1)):
                with self.subTest(digest=bad_digest, budget=budget):
                    with self.assertRaises(shared.AdmissionError):
                        shared.verified_archive_bytes(path, bad_digest, budget)
            linked = root / "link.zip"
            linked.symlink_to(path)
            for bad_path in (linked, root, root / "missing.zip"):
                with self.assertRaises(shared.AdmissionError):
                    shared.verified_archive_bytes(bad_path, digest, len(data))
            path.write_bytes(b"")
            with self.assertRaises(shared.AdmissionError):
                shared.verified_archive_bytes(path, "sha256:" + hashlib.sha256(b"").hexdigest(), len(data))

    def test_both_game_validators_reject_linked_artifact_before_zip_parse(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "candidate.zip"
            path.write_bytes(b"candidate")
            linked = path.with_name("link.zip")
            linked.symlink_to(path)
            digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
            with self.assertRaisesRegex(shared.AdmissionError, "linked"):
                tactical.verify_archive(linked, digest)
            with self.assertRaisesRegex(shared.AdmissionError, "linked"):
                bridge.verify_archive(linked, digest, "a"*40)

    def test_existing_adapters_share_core_without_weakening_bridge(self):
        self.assertIs(tactical.AdmissionError, shared.AdmissionError)
        self.assertIs(bridge.AdmissionError, shared.AdmissionError)
        self.assertEqual(tactical.POLICY.max_zip, tactical.MAX_ZIP)
        self.assertEqual(bridge.POLICY.max_zip, bridge.MAX_ZIP)
        self.assertTrue(bridge.POLICY.require_head_repository)
        self.assertTrue(bridge.POLICY.require_artifact_run)

    def test_new_policy_defaults_strict_and_rejects_untrusted_paths(self):
        args = ("evilsysadmin/new-game", "ci.yml", (("validate", frozenset({"Build"})),),
                "new-game-staging-", 1000)
        policy = shared.ReleasePolicy(*args)
        self.assertTrue(policy.require_head_repository)
        self.assertTrue(policy.require_artifact_run)
        for index, value in ((0, "attacker/game"), (1, "../ci.yml"),
                             (3, "../release-"), (4, True), (2, ())):
            bad = list(args)
            bad[index] = value
            with self.assertRaises(shared.AdmissionError):
                shared.ReleasePolicy(*bad)

    def test_shared_reader_retries_transient_http_without_weakening_admission(self):
        import io
        import urllib.error
        from unittest.mock import MagicMock, patch
        import github_evidence_retry as retry
        reader = shared.GithubEvidenceReader(tactical.POLICY, "synthetic")
        path = "/repos/" + tactical.POLICY.repository + "/commits/main"
        error = lambda: urllib.error.HTTPError("https://api.github.com" + path, 503, "test", {}, None)
        response = MagicMock()
        response.status = 200
        response.read.return_value = b'{"sha": "' + b'a' * 40 + b'"}'
        context = MagicMock()
        context.__enter__.return_value = response
        reader.opener = MagicMock()
        reader.opener.open.side_effect = [error(), context]
        with patch.object(retry.time, "sleep"):
            self.assertEqual(shared.current_sha(reader, tactical.POLICY), "a" * 40)
        self.assertEqual(reader.opener.open.call_count, 2)
        reader.opener.reset_mock()
        reader.opener.open.side_effect = [error() for _ in range(5)]
        with patch.object(retry.time, "sleep"):
            with self.assertRaisesRegex(shared.AdmissionError, "GITHUB_UPSTREAM_UNAVAILABLE"):
                shared.current_sha(reader, tactical.POLICY)
        self.assertEqual(reader.opener.open.call_count, 5)

if __name__ == "__main__":
    unittest.main()


class PrivateR2GodotProfileTests(unittest.TestCase):
    SHA = "b" * 40
    REPO = "evilsysadmin/shadowops-black-protocol"

    def policy(self):
        return shared.profile_policy("private-r2-godot-v1", self.REPO,
                                     "blackprotocol-staging", 40 * 1024 * 1024)

    def reader(self, policy, runs, steps=None):
        """Serve fixed evidence, refusing any path outside the real allowlist."""
        import re
        route = shared.GithubEvidenceReader(policy, private=False)._allowed_route()
        steps = shared.PRIVATE_R2_GODOT_JOBS[0][1] if steps is None else steps
        name = "blackprotocol-staging-" + self.SHA
        artifact = {"name": name, "id": 7, "expired": False, "size_in_bytes": 1000,
                    "digest": "sha256:" + "c" * 64,
                    "workflow_run": {"id": 42, "head_sha": self.SHA, "head_branch": "main"}}
        responses = {
            "/commits/main": {"sha": self.SHA},
            "/actions/runs/42/jobs?per_page=100": {"jobs": [{
                "name": "export", "status": "completed", "conclusion": "success",
                "completed_at": "2026-12-23T00:00:00Z",
                "steps": [{"name": s, "status": "completed", "conclusion": "success"} for s in steps]}]},
            "/actions/runs/42/artifacts?per_page=100": {"artifacts": [artifact]},
        }

        class Reader:
            def get(_, path):
                if not re.fullmatch(route, path):
                    raise shared.AdmissionError("GitHub evidence path outside allowlist")
                if "/actions/workflows/" in path:
                    return {"workflow_runs": runs}
                return responses[path.removeprefix("/repos/" + self.REPO)]
        return Reader()

    def run_row(self, event, run_id=42):
        return {"id": run_id, "head_sha": self.SHA, "head_branch": "main", "event": event,
                "status": "completed", "conclusion": "success",
                "head_repository": {"full_name": self.REPO}}

    def test_profile_fixes_workflow_job_event_and_namespace(self):
        policy = self.policy()
        self.assertEqual((policy.workflow, policy.event, policy.artifact_prefix),
                         ("web-export.yml", "workflow_dispatch", "blackprotocol-staging-"))
        self.assertEqual([name for name, _ in policy.jobs], ["export"])
        self.assertTrue(policy.require_head_repository and policy.require_artifact_run)
        with self.assertRaises(shared.AdmissionError):
            shared.profile_policy("private-r2-godot-v1", self.REPO, "blackprotocol-staging",
                                  50 * 1024 * 1024 + 1)

    def test_admits_only_an_explicit_export_on_main(self):
        policy = self.policy()
        proof = shared.admit(self.reader(policy, [self.run_row("workflow_dispatch")]), self.SHA, policy)
        self.assertEqual(proof, {"source_sha": self.SHA, "run_id": 42, "artifact_id": 7,
                                 "artifact_digest": "sha256:" + "c" * 64,
                                 "artifact_name": "blackprotocol-staging-" + self.SHA})
        # A push run (export without upload) is never evidence for this profile.
        with self.assertRaises(shared.AdmissionError):
            shared.admit(self.reader(policy, [self.run_row("push")]), self.SHA, policy)
        with self.assertRaises(shared.SourceCIPending):
            shared.admit(self.reader(policy, []), self.SHA, policy)

    def test_head_repository_matches_github_display_casing_only(self):
        policy = self.policy()
        row = self.run_row("workflow_dispatch")
        row["head_repository"] = {"full_name": "evilsysadmin/ShadowOps-black-protocol"}
        self.assertEqual(shared.admit(self.reader(policy, [row]), self.SHA, policy)["run_id"], 42)
        for other in ("evilsysadmin/ShadowOps-black-protocol-fork", "attacker/ShadowOps-black-protocol",
                      None):
            row["head_repository"] = {"full_name": other}
            with self.assertRaises(shared.AdmissionError):
                shared.admit(self.reader(policy, [row]), self.SHA, policy)

    def test_skipped_boot_or_upload_step_is_refused(self):
        policy = self.policy()
        for missing in ("Boot the export in Chromium",
                        "Upload SHA-bound Web candidate for Infra admission"):
            steps = shared.PRIVATE_R2_GODOT_JOBS[0][1] - {missing}
            with self.assertRaises(shared.AdmissionError):
                shared.admit(self.reader(policy, [self.run_row("workflow_dispatch")], steps),
                             self.SHA, policy)

    def test_reader_allowlist_follows_the_profile_event(self):
        dispatch = shared.GithubEvidenceReader(self.policy(), private=False)
        push = shared.GithubEvidenceReader(
            shared.profile_policy("protected-web-v1", self.REPO, "blackprotocol-staging", 1000),
            private=False)
        query = "/runs?head_sha=" + self.SHA + "&branch=main&event={}&per_page=50"
        base = "/repos/" + self.REPO + "/actions/workflows/"
        with self.assertRaises(shared.AdmissionError):
            dispatch.get(base + "web-export.yml" + query.format("push"))
        with self.assertRaises(shared.AdmissionError):
            push.get(base + "ci.yml" + query.format("workflow_dispatch"))

    def test_ancestor_of_main_only_when_explicitly_allowed(self):
        policy = self.policy()
        main = "c" * 40
        base = self.reader(policy, [self.run_row("workflow_dispatch")])

        def reader(compare):
            class Reader:
                def get(_, path):
                    if path.endswith("/commits/main"):
                        return {"sha": main}
                    if "/compare/" in path:
                        self.assertEqual(path, "/repos/" + self.REPO + "/compare/"
                                         + self.SHA + "..." + main + "?per_page=1")
                        return compare
                    return base.get(path)
            return Reader()
        ahead = {"status": "ahead", "ahead_by": 3, "behind_by": 0,
                 "base_commit": {"sha": self.SHA}, "merge_base_commit": {"sha": self.SHA}}
        proof = shared.admit(reader(ahead), self.SHA, policy, allow_ancestor=True)
        self.assertEqual(proof["run_id"], 42)
        with self.assertRaises(shared.SourceSuperseded):
            shared.admit(reader(ahead), self.SHA, policy)
        for bad in ({**ahead, "status": "diverged", "behind_by": 1}, {**ahead, "behind_by": 1},
                    {**ahead, "merge_base_commit": {"sha": "d" * 40}}, {**ahead, "ahead_by": 0}, {}):
            with self.subTest(bad=bad), self.assertRaises(shared.AdmissionError):
                shared.admit(reader(bad), self.SHA, policy, allow_ancestor=True)
        route = shared.GithubEvidenceReader(policy, private=False)._allowed_route()
        import re
        self.assertTrue(re.fullmatch(route, "/repos/" + self.REPO + "/compare/"
                                     + self.SHA + "..." + main + "?per_page=1"))
        self.assertFalse(re.fullmatch(route, "/repos/" + self.REPO + "/compare/main...HEAD?per_page=1"))

    def test_existing_profiles_keep_push_and_events_are_closed(self):
        for profile, budget in (("protected-web-v1", 1000), ("sealed-html-v1", 1000)):
            self.assertEqual(shared.profile_policy(profile, self.REPO, "game", budget).event, "push")
        with self.assertRaises(shared.AdmissionError):
            shared.ReleasePolicy(self.REPO, "ci.yml", (("validate", frozenset({"Build"})),),
                                 "game-", 1000, event="pull_request")
