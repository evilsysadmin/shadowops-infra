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
                   ci_path=".github/workflows/godot-web.yml", sha=SHA, dispatch_failure=False,
                   sibling_ready="1", sibling_failure=False, ancestor="true"):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name)
            gh = path / "gh"
            gh.write_text("""#!/usr/bin/env python3
import os, pathlib, sys
args = sys.argv[1:]
if args == ["api", "repos/" + os.environ["SOURCE_REPO"] + "/commits/main", "--jq", ".sha"]:
    assert os.environ["GH_TOKEN"] == "reader"
    print(os.environ["CURRENT"])
elif args[0] == "api" and "/compare/" in args[1]:
    assert os.environ["GH_TOKEN"] == "reader"
    assert os.environ["SOURCE_REPO"] == "evilsysadmin/pawn-action"
    assert args[1].endswith("/compare/" + os.environ["SOURCE_SHA"] + "..." + os.environ["CURRENT"] + "?per_page=1")
    assert args[2] == "--jq"
    sha = os.environ["SOURCE_SHA"]
    for guard in ('.status == "ahead"', '.ahead_by > 0', '.behind_by == 0',
                  '.base_commit.sha == "' + sha + '"', '.merge_base_commit.sha == "' + sha + '"'):
        assert guard in args[3]
    print(os.environ["ANCESTOR"])
elif args[0] == "api" and "/actions/workflows/" in args[1]:
    assert os.environ["GH_TOKEN"] == "reader"
    assert os.environ["SOURCE_REPO"] == "evilsysadmin/football-of-matthias"
    sibling = {"chess-football-godot-poc.yml": "football-xi-endurance.yml",
               "football-xi-endurance.yml": "chess-football-godot-poc.yml"}[os.environ["CI_PATH"].split("/")[-1]]
    sha = os.environ["SOURCE_SHA"]
    assert args[1] == "repos/" + os.environ["SOURCE_REPO"] + "/actions/workflows/" + sibling + "/runs?head_sha=" + sha + "&branch=main&event=push&per_page=20"
    assert args[2] == "--jq"
    for guard in ('.head_sha == "' + sha + '"', '.head_branch == "main"', '.event == "push"', '.status == "completed"', '.conclusion == "success"'):
        assert guard in args[3]
    if os.environ["SIBLING_FAILURE"] == "1":
        raise SystemExit(1)
    print(os.environ["SIBLING_READY"])
elif args[:2] == ["workflow", "run"]:
    routes = {
        "evilsysadmin/pawn-action": ("pawn-action-private-release.yml", ["-f", "operation=release", "-f", "source_sha=" + os.environ["SOURCE_SHA"]]),
        "evilsysadmin/football-of-matthias": ("football-pages-staging.yml", []),
        "evilsysadmin/snooker-of-matthias": ("snooker-pages-release.yml", []),
        "evilsysadmin/matthias-bridge-squad": ("bridgesquad-source-admission.yml", []),
        "evilsysadmin/tactical-shadowops": ("tactical-staging.yml", ["-f", "mode=release"]),
    }
    publisher, inputs = routes[os.environ["SOURCE_REPO"]]
    assert args == ["workflow", "run", publisher, "--repo", "evilsysadmin/shadowops-infra", "--ref", "main"] + inputs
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
                   "DISPATCH_FAILURE": "1" if dispatch_failure else "0",
                   "ANCESTOR": ancestor,
                   "SIBLING_READY": sibling_ready,
                   "SIBLING_FAILURE": "1" if sibling_failure else "0"}
            result = subprocess.run(["bash", "-c", SCRIPT], env=env, text=True,
                                    capture_output=True, timeout=10)
            return result, marker.read_text().splitlines() if marker.exists() else []

    def test_shared_shell_parses(self):
        result = subprocess.run(["bash", "-n"], input=SCRIPT, text=True,
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_registered_current_source_dispatches_once(self):
        result, calls = self.run_signal()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ["sent"])

    def test_additional_fixed_routes_dispatch_once(self):
        for repo, ci_path in (
            ("football-of-matthias", "chess-football-godot-poc.yml"),
            ("football-of-matthias", "football-xi-endurance.yml"),
            ("snooker-of-matthias", "ci.yml"),
            ("matthias-bridge-squad", "pages.yml"),
            ("tactical-shadowops", "ci.yml"),
        ):
            with self.subTest(repo=repo, ci_path=ci_path):
                result, calls = self.run_signal(repo="evilsysadmin/" + repo, ci_path=".github/workflows/" + ci_path)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls, ["sent"])

    def test_bridge_signal_cannot_select_activation_or_production(self):
        for workflow in ("bridgesquad-staging.yml", "bridgesquad-production-release.yml", "ci.yml"):
            result, calls = self.run_signal(
                repo="evilsysadmin/matthias-bridge-squad", ci_path=".github/workflows/" + workflow)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(calls, [])
        self.assertNotIn("publisher=bridgesquad-staging.yml", WORKFLOW)
        self.assertNotIn("publisher=bridgesquad-production-release.yml", WORKFLOW)

    def test_football_waits_for_other_green_ci_without_polling(self):
        for workflow in ("chess-football-godot-poc.yml", "football-xi-endurance.yml"):
            route = {"repo": "evilsysadmin/football-of-matthias",
                     "ci_path": ".github/workflows/" + workflow}
            result, calls = self.run_signal(**route, sibling_ready="0", secret="")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("WAITING_FOR_SIBLING", result.stdout)
            self.assertEqual(calls, [])
            for fault in ({"sibling_ready": "invalid"}, {"sibling_failure": True}):
                result, calls = self.run_signal(**route, **fault)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [])

    def test_queued_pawn_ancestor_dispatches_and_divergence_fails(self):
        result, calls = self.run_signal(current="b" * 40)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ["sent"])
        result, calls = self.run_signal(current="b" * 40, ancestor="false")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, [])

    def test_unmigrated_publishers_still_require_current_main(self):
        result, calls = self.run_signal(repo="evilsysadmin/snooker-of-matthias",
            ci_path=".github/workflows/ci.yml", current="b" * 40, secret="")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [])

    def test_unknown_route_missing_secret_and_malformed_sha_fail_closed(self):
        for fault in ({"repo": "other/pawn-action"}, {"ci_path": ".github/workflows/other.yml"},
                      {"repo": "evilsysadmin/football-of-matthias", "ci_path": ".github/workflows/godot-web.yml"},
                      {"secret": ""}, {"sha": "abc"}, {"current": "not-a-sha"}):
            with self.subTest(fault=fault):
                result, calls = self.run_signal(**fault)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [])

    def test_ambiguous_dispatch_failure_is_not_retried(self):
        result, calls = self.run_signal(dispatch_failure=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, ["sent"])

    def test_contracted_publishers_never_reintroduce_scheduled_delivery(self):
        # Only publishers whose polling retirement is already merged. Extend
        # this list as each additional project completes the contract phase.
        for filename in (
            "tactical-staging.yml",
            "chronicles-api-staging.yml",
            "chronicles-pages-release.yml",
            "staradvs-pages-staging.yml",
            "staradvs-protected-candidate.yml",
            "pawn-action-private-release.yml",
            "football-pages-staging.yml",
            "snooker-pages-release.yml",
            "snooker-staging-watchdog.yml",
        ):
            with self.subTest(publisher=filename):
                workflow = (ROOT / ".github/workflows" / filename).read_text()
                self.assertNotRegex(workflow, r"(?m)^\s+schedule\s*:")
                self.assertRegex(workflow, r"(?m)^  workflow_dispatch\s*:")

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
        self.assertIn("actions: read", WORKFLOW)
        self.assertNotIn("actions: write", WORKFLOW)
        self.assertNotIn("actions/checkout@", WORKFLOW)
        self.assertNotIn("download-artifact", WORKFLOW)
        self.assertNotIn("secrets: inherit", WORKFLOW)
        self.assertNotIn("inputs:", WORKFLOW)


if __name__ == "__main__":
    unittest.main()
