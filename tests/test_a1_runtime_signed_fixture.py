"""CI contract for a synthetic, non-deployable ARM64 image pair."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/a1-runtime-container-lab.yml").read_text()
CONTEXT = (ROOT / "tests/fixtures/a1-runtime/.dockerignore").read_text().splitlines()


class SignedFixtureContract(unittest.TestCase):
    def test_candidate_has_exact_source_and_both_lifecycle_gates(self):
        job = WORKFLOW.split("  signed-pilot-pair:", 1)[1]
        for required in ("needs: [lifecycle, arm-lifecycle]",
                         "github.repository == 'evilsysadmin/shadowops-infra'",
                         "github.event_name == 'push'", "github.ref == 'refs/heads/main'",
                         "variant: [a, b]", "runs-on: ubuntu-24.04-arm",
                         "--platform linux/arm64 --push", "--source-ref refs/heads/main",
                         '--source-digest "$GITHUB_SHA"', '--tag "$IMAGE:sha-${GITHUB_SHA}-${VARIANT}"',
                         "subject-digest: ${{ steps.build.outputs.digest }}",
                         "--bundle-from-oci", "deployment=false"):
            self.assertIn(required, job)
        self.assertEqual(job.count('gh api "repos/$GITHUB_REPOSITORY/commits/main"'), 2)
        for forbidden in ("pull_request_target", "workflow_dispatch:", "environment:", "secrets.",
                          "\n          oci ", "ssh ", "sudo ", "docker run", "upload-artifact", ":latest",
                          "docker/build-push-action"):
            self.assertNotIn(forbidden, job)

    def test_context_is_explicit_allowlist(self):
        self.assertEqual(CONTEXT, ["**", "!Dockerfile", "!application.py",
                                   "!container_entrypoint.py", "!container_probe.py"])
        self.assertIn("tests/fixtures/a1-runtime", WORKFLOW)
        self.assertIn("ghcr.io/evilsysadmin/shadowops-a1-runtime-fixture", WORKFLOW)


if __name__ == "__main__":
    unittest.main()
