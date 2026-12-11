"""Offline command and execution contract tests: subprocess mocked, no provider calls."""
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

    def test_tactical_execution_uses_verified_command_and_minimal_credentials(self):
        env = {"PATH": "/usr/bin", "HOME": "/tmp", "CLOUDFLARE_ACCOUNT_ID": "a"*32,
               "CLOUDFLARE_API_TOKEN": "fixture-token", "GH_TOKEN": "source-secret",
               "INFRA_GH_TOKEN": "infra-secret", "OCI_PRIVATE_KEY": "oci-secret",
               "NODE_OPTIONS": "--require untrusted.js", "WRANGLER_SEND_METRICS": "true"}
        with patch.object(publish.tactical, "verify", return_value={
                "files": {"_worker.js": {"sha256": WORKER}}}), \
             patch.object(publish.subprocess, "run") as run:
            expected = self.plan()["argv"]
            publish.execute_tactical_upload(self.root, SHA, DIGEST, environ=env)
        run.assert_called_once_with(expected, check=True, env={
            "PATH": "/usr/bin", "HOME": "/tmp", "CLOUDFLARE_ACCOUNT_ID": "a"*32,
            "CLOUDFLARE_API_TOKEN": "fixture-token", "WRANGLER_SEND_METRICS": "false"})

    def test_execution_never_runs_on_missing_credentials_invalid_bundle_or_unknown_cli(self):
        with patch.object(publish.subprocess, "run") as run:
            with self.assertRaises(publish.PublishPlanError):
                publish.execute_tactical_upload(self.root, SHA, DIGEST, environ={})
            with patch.object(publish.tactical, "verify", side_effect=publish.tactical.PackageError("bad")):
                with self.assertRaises(publish.tactical.PackageError):
                    publish.execute_tactical_upload(self.root, SHA, DIGEST, environ={
                        "CLOUDFLARE_ACCOUNT_ID": "a"*32, "CLOUDFLARE_API_TOKEN": "fixture"})
            self.assertEqual(publish.main(["unknown-production", str(self.root), SHA, DIGEST]), 2)
            run.assert_not_called()

    def bridge_env(self):
        return {"PATH": "/usr/bin", "HOME": "/tmp", "CLOUDFLARE_ACCOUNT_ID": "a"*32,
                "CLOUDFLARE_API_TOKEN": "fixture-token", "GH_TOKEN": "github-secret",
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REPOSITORY": "evilsysadmin/shadowops-infra",
                "GITHUB_REF": "refs/heads/main",
                "BRIDGESQUAD_RELEASE_CONFIRM": "RELEASE_BRIDGESQUAD_PRODUCTION"}

    def test_bridge_production_execution_uses_same_isolated_transport(self):
        with patch.object(publish.bridge, "verify") as verify, \
             patch.object(publish.subprocess, "run") as run:
            publish.execute_bridge_upload(self.root, SHA, DIGEST, environ=self.bridge_env())
        verify.assert_called_once_with(self.root, DIGEST, SHA)
        run.assert_called_once_with(
            ["npx", "--yes", "wrangler@4.127.1", "pages", "deploy", str(self.root),
             "--project-name", "bridgesquad-production", "--branch", "main",
             "--commit-hash", SHA, "--commit-dirty=false"],
            check=True, env={"PATH": "/usr/bin", "HOME": "/tmp",
                             "CLOUDFLARE_ACCOUNT_ID": "a"*32,
                             "CLOUDFLARE_API_TOKEN": "fixture-token",
                             "WRANGLER_SEND_METRICS": "false"})

    def test_bridge_production_context_and_bad_package_fail_closed(self):
        with patch.object(publish.subprocess, "run") as run, \
             patch.object(publish.bridge, "verify") as verify:
            for field, value in (("GITHUB_EVENT_NAME", "pull_request"),
                                 ("GITHUB_REPOSITORY", "evilsysadmin/other"),
                                 ("GITHUB_REF", "refs/heads/feature"),
                                 ("BRIDGESQUAD_RELEASE_CONFIRM", "")):
                with self.subTest(field=field):
                    with self.assertRaises(publish.PublishPlanError):
                        publish.execute_bridge_upload(self.root, SHA, DIGEST,
                            environ={**self.bridge_env(), field: value})
            verify.assert_not_called()
            verify.side_effect = publish.bridge.PackageError("bad")
            with self.assertRaises(publish.bridge.PackageError):
                publish.execute_bridge_upload(self.root, SHA, DIGEST, environ=self.bridge_env())
            run.assert_not_called()

    def test_bridge_cli_routes_only_to_fixed_production_adapter(self):
        with patch.object(publish, "execute_bridge_upload") as execute:
            self.assertEqual(publish.main(["bridgesquad-production", str(self.root), SHA, DIGEST]), 0)
            execute.assert_called_once_with(self.root, SHA, DIGEST)

    def test_cli_failure_is_not_reported_as_deployment_success(self):
        with patch.object(publish, "execute_tactical_upload",
                          side_effect=publish.subprocess.CalledProcessError(1, ["npx"])):
            self.assertEqual(publish.main(["tactical-staging", str(self.root), SHA, DIGEST]), 1)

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
