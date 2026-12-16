"""Offline behavioral tests of the actual shared workflow shell."""
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/game-staging-signal.yml").read_text()
SCRIPT = textwrap.dedent(WORKFLOW.split("        run: |\n", 1)[1])
SHA = "a" * 40


class GameStagingSignalTests(unittest.TestCase):
    def run_signal(self, *, current=SHA, secret="fixture", repo="evilsysadmin/pawn-action",
                   ci_path=".github/workflows/godot-web.yml", sha=SHA, dispatch_failure=False):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name)
            gh = path / "gh"
            gh.write_text("""#!/usr/bin/env python3
import os, pathlib, sys
args = sys.argv[1:]
if args == ["api", "repos/evilsysadmin/pawn-action/commits/main", "--jq", ".sha"]:
    assert os.environ["GH_TOKEN"] == "reader"
    print(os.environ["CURRENT"])
elif args == ["workflow", "run", "pawn-action-private-release.yml", "--repo", "evilsysadmin/shadowops-infra", "--ref", "main", "-f", "operation=release", "-f", "source_sha=" + os.environ["SOURCE_SHA"]]:
    assert os.environ["GH_TOKEN"] == "fixture"
    with pathlib.Path(os.environ["MARKER"]).open("a") as out:
        out.write("sent\\n")
    if os.environ["DISPATCH_FAILURE"] == "1":
        raise SystemExit(1)
else:
    raise SystemExit(2)
""")
            gh.chmod(0o755)
            marker = path / "sent"
            env = {**os.environ, "PATH": name + os.pathsep + os.environ["PATH"],
                   "SOURCE_REPO": repo, "CI_PATH": ci_path, "SOURCE_SHA": sha,
                   "CURRENT": current, "SOURCE_READ_TOKEN": "reader",
                   "INFRA_ACTIONS_TOKEN": secret, "MARKER": str(marker),
                   "DISPATCH_FAILURE": "1" if dispatch_failure else "0"}
            result = subprocess.run(["bash", "-c", SCRIPT], env=env, text=True,
                                    capture_output=True, timeout=10)
            return result, marker.read_text().splitlines() if marker.exists() else []

    def test_registered_current_source_dispatches_once(self):
        result, calls = self.run_signal()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ["sent"])

    def test_superseded_source_is_noop(self):
        result, calls = self.run_signal(current="b" * 40, secret="")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [])

    def test_unknown_route_missing_secret_and_malformed_sha_fail_closed(self):
        for fault in ({"repo": "other/pawn-action"}, {"ci_path": ".github/workflows/other.yml"},
                      {"secret": ""}, {"sha": "abc"}, {"current": "not-a-sha"}):
            with self.subTest(fault=fault):
                result, calls = self.run_signal(**fault)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [])

    def test_ambiguous_dispatch_failure_is_not_retried(self):
        result, calls = self.run_signal(dispatch_failure=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, ["sent"])

    def test_original_event_and_permission_fences(self):
        for guard in ("github.event_name == 'workflow_run'",
                      "github.ref == 'refs/heads/main'",
                      "github.event.workflow_run.repository.full_name == github.repository",
                      "github.event.workflow_run.head_repository.full_name == github.repository",
                      "github.event.workflow_run.event == 'push'",
                      "github.event.workflow_run.head_branch == 'main'",
                      "github.event.workflow_run.conclusion == 'success'",
                      "vars.SHADOWOPS_STAGING_AUTO_RELEASE == 'enabled'"):
            self.assertIn(guard, WORKFLOW)
        self.assertNotIn("vars.SHADOWOPS_STAGING_AUTO_RELEASE !=", WORKFLOW)
        self.assertIn("workflow_call:", WORKFLOW)
        self.assertIn("contents: read", WORKFLOW)
        self.assertNotIn("actions/checkout@", WORKFLOW)
        self.assertNotIn("download-artifact", WORKFLOW)
        self.assertNotIn("secrets: inherit", WORKFLOW)
        self.assertNotIn("inputs:", WORKFLOW)


if __name__ == "__main__":
    unittest.main()
