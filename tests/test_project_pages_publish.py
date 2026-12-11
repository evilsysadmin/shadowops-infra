"""Pure command contract tests: no subprocesses, credentials or provider calls."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_pages_publish as publish

SHA = "a" * 40
DIGEST = "sha256:" + "b" * 64
WORKER = "c" * 64


class PagesPublishPlanTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "bundle with spaces"
        self.root.mkdir()

    def plan(self, app="tactical-shadowops", env="staging", sha=SHA, digest=DIGEST):
        return publish.plan_upload(app, env, self.root, sha, digest)

    def test_tactical_uses_verified_manifest_and_exact_composite_command(self):
        with patch.object(publish.tactical, "verify", return_value={
                "files": {"_worker.js": {"sha256": WORKER}}}) as verify:
            result = self.plan()
        verify.assert_called_once_with(self.root, SHA, DIGEST)
        tag = publish.composite.composite(SHA, DIGEST, WORKER)
        self.assertEqual(result["argv"], [
            "npx", "--yes", "wrangler@4.127.1", "pages", "deploy", str(self.root),
            "--project-name", "tactical-staging", "--branch", "main",
            "--commit-hash", SHA, "--commit-dirty=false", "--commit-message", tag])
        self.assertIs(result["publication_authorized"], False)
        self.assertEqual(result["deployment"], "not-executed")

    def test_bridge_production_is_fixed_and_preserves_no_composite_flag(self):
        with patch.object(publish.bridge, "verify") as verify:
            result = self.plan("matthias-bridge-squad", "production")
        verify.assert_called_once_with(self.root, DIGEST, SHA)
        self.assertEqual(result["argv"], [
            "npx", "--yes", "wrangler@4.127.1", "pages", "deploy", str(self.root),
            "--project-name", "bridgesquad-production", "--branch", "main",
            "--commit-hash", SHA, "--commit-dirty=false"])
        self.assertIs(result["publication_authorized"], False)

    def test_rejects_cross_environment_foreign_target_and_unpinned_inputs(self):
        with patch.object(publish.tactical, "verify") as tactical, \
             patch.object(publish.bridge, "verify") as bridge:
            for app, env in (("tactical-shadowops", "production"),
                             ("matthias-bridge-squad", "staging"),
                             ("foreign", "staging"), ("--project-name", "production")):
                with self.assertRaises(publish.PublishPlanError):
                    self.plan(app, env)
            for sha, digest in (("main", DIGEST), (SHA, "invalid"), (None, DIGEST)):
                with self.assertRaises(publish.PublishPlanError):
                    self.plan(sha=sha, digest=digest)
            tactical.assert_not_called()
            bridge.assert_not_called()

    def test_descriptor_drift_refuses_before_package_verification(self):
        with patch.object(publish.onboarding, "catalog", return_value={
                "tactical-shadowops": {"frontend": {"project": "foreign-staging"}}}), \
             patch.object(publish.tactical, "verify") as verify:
            with self.assertRaises(publish.PublishPlanError):
                self.plan()
            verify.assert_not_called()

    def test_failed_bundle_verification_produces_no_plan(self):
        with patch.object(publish.tactical, "verify", side_effect=publish.tactical.PackageError("bad")):
            with self.assertRaises(publish.tactical.PackageError):
                self.plan()
        with patch.object(publish.bridge, "verify", side_effect=publish.bridge.PackageError("bad")):
            with self.assertRaises(publish.bridge.PackageError):
                self.plan("matthias-bridge-squad", "production")

    def test_linked_or_missing_bundle_refused_before_verification(self):
        for path in (self.root.with_name("absent"), self.root.with_name("linked")):
            if path.name == "linked":
                path.symlink_to(self.root, target_is_directory=True)
            with patch.object(publish.tactical, "verify") as verify:
                with self.assertRaises(publish.PublishPlanError):
                    publish.plan_upload("tactical-shadowops", "staging", path, SHA, DIGEST)
                verify.assert_not_called()


if __name__ == "__main__":
    unittest.main()
