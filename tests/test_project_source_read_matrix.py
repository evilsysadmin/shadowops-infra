"""Offline matrix discovery and workflow boundary contracts."""
from dataclasses import replace
from types import SimpleNamespace
from pathlib import Path
import sys
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import project_source_read_matrix as matrix
import project_onboarding as onboarding

WORKFLOW = ROOT / ".github/workflows/project-source-read-matrix.yml"


class SourceReadMatrixTests(unittest.TestCase):
    def test_current_catalog_excludes_source_only_bridge(self):
        rows = matrix.matrix()["include"]
        self.assertIn({"project": "tactical-shadowops", "repository": "tactical-shadowops"}, rows)
        self.assertNotIn("matthias-bridge-squad", [row["project"] for row in rows])

    def test_second_private_project_requires_no_workflow_edit(self):
        policy, _ = onboarding.release_registration("tactical-shadowops")
        descriptors = {
            "new-private": {"source": {"access": "private"}},
            "public": {"source": {"access": "public"}},
            "unregistered": {"source": {"access": "private"}},
        }
        registered = {"new-private": (replace(policy, repository="evilsysadmin/new-private"), True),
                      "public": (replace(policy, repository="evilsysadmin/public"), False)}
        with patch.object(onboarding, "catalog", return_value=descriptors), patch.object(onboarding, "release_catalog", return_value=registered):
            self.assertEqual(matrix.matrix(), {"include": [
                {"project": "new-private", "repository": "new-private"}]})

    def test_invalid_scope_fails_closed(self):
        policy, _ = onboarding.release_registration("tactical-shadowops")
        for changes in ({"repository": "foreign/tactical-shadowops"},
                        {"require_head_repository": False},
                        {"require_artifact_run": False}):
            # Inject malformed upstream evidence without bypassing the real policy constructor.
            bad = SimpleNamespace(**(vars(policy) | changes))
            with patch.object(onboarding, "release_catalog",
                              return_value={"tactical-shadowops": (bad, True)}):
                with self.assertRaises(onboarding.OnboardingError):
                    matrix.matrix()

    def test_pilot_reports_disabled_and_manual_validation_fails_closed(self):
        block = WORKFLOW.read_text().split("      - name: Explain selected source-read mode\n", 1)[1]
        block = block.split("  observe:\n", 1)[0].split("        run: |\n", 1)[1]
        script = "\n".join(line[10:] for line in block.splitlines())
        for mode, event, expected, message in (
            ("", "push", 0, "pilot disabled"),
            ("legacy", "workflow_dispatch", 1, "pilot disabled"),
            ("", "workflow_dispatch", 1, "pilot disabled"),
            ("github-app", "workflow_dispatch", 0, "still requires successful observation"),
            ("unexpected-value", "push", 1, "Invalid source-read mode"),
        ):
            with self.subTest(mode=mode, event=event), tempfile.TemporaryDirectory() as tmp:
                summary = Path(tmp) / "summary"
                env = dict(os.environ, SOURCE_READ_AUTH=mode, GITHUB_EVENT_NAME=event,
                           GITHUB_STEP_SUMMARY=str(summary))
                result = subprocess.run(["bash", "-c", script], env=env,
                                        capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertIn(message, summary.read_text())
                self.assertNotIn("unexpected-value", result.stdout + result.stderr)

    def test_workflow_uses_opt_in_per_repository_ephemeral_read_tokens(self):
        source = WORKFLOW.read_text().split("  fleet:\n", 1)[0]
        self.assertIn("permissions:\n  contents: read\n  actions: read", source)
        self.assertIn("vars.SHADOWOPS_SOURCE_READ_AUTH == 'github-app'", source)
        self.assertIn("needs.discover.outputs.count != '0'", source)
        self.assertIn("fail-fast: false", source)
        self.assertIn("max-parallel: 4", source)
        self.assertIn("repositories: ${{ matrix.repository }}", source)
        self.assertIn("permission-contents: read\n          permission-actions: read", source)
        self.assertIn("GH_TOKEN: ${{ steps.source-token.outputs.token }}", source)
        self.assertIn('python3 scripts/project_onboarding.py "$PROJECT" --admit-current-release', source)
        self.assertIn("github.ref == 'refs/heads/main'", source)
        self.assertNotIn("TACTICAL_SOURCE_READ_TOKEN", source)
        self.assertNotIn("CLOUDFLARE", source)
        self.assertNotIn("skip-token-revoke", source)
        self.assertNotIn("environment:", source)
        self.assertNotIn("schedule:", source)
        self.assertNotRegex(source, r"(?m)^\s+\w+: write\s*$")
