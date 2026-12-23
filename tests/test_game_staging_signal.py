"""Offline behavioral tests of the actual shared workflow shell."""
import os
import io
import json
import sys
import urllib.error
from unittest.mock import Mock
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/game-staging-signal.yml").read_text()
SCRIPT = textwrap.dedent(WORKFLOW.split("        run: |\n", 1)[1])
SHA = "a" * 40
# Execute the actual embedded reviewed helper without performing network I/O.
HELPER = SCRIPT.split("python3 - <<'PAWN_DISPATCH_PY'\n", 1)[1].split("\nPAWN_DISPATCH_PY", 1)[0]
NAMESPACE = {"__name__": "offline_dispatch_test"}
exec(compile(HELPER, "pawn-dispatch", "exec"), NAMESPACE)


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
        "evilsysadmin/ShadowOps-black-protocol": ("project-private-r2-update.yml", [
            "-f", "project=shadowops-black-protocol", "-f", "source_sha=" + os.environ["SOURCE_SHA"],
            "-f", "previous_sha=", "-f", "confirm=UPDATE_PRIVATE_R2_STAGING"]),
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
            # The shell test verifies routing, while the actual embedded helper
            # is separately exercised below with controlled HTTP responses.
            python = path / "python3"
            python.write_text("#!" + sys.executable + "\n" + """import os, pathlib, sys
if sys.argv[1:] == ["-"]:
    assert os.environ["SOURCE_REPO"] == "evilsysadmin/pawn-action"
    assert os.environ["INFRA_ACTIONS_TOKEN"] == "fixture"
    assert "def dispatch(" in sys.stdin.read()
    with pathlib.Path(os.environ["MARKER"]).open("a") as out:
        out.write("sent\\n")
    raise SystemExit(int(os.environ["DISPATCH_FAILURE"]))
os.execv(sys.executable, [sys.executable, *sys.argv[1:]])
""")
            python.chmod(0o755)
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
            ("ShadowOps-black-protocol", "web-export.yml"),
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



class PawnDispatchRateLimitTests(unittest.TestCase):
    def rejected(self, code, headers):
        return urllib.error.HTTPError(NAMESPACE["URL"], code, "fixture", headers, io.BytesIO(b""))

    def invoke(self, effects):
        opener = Mock()
        opener.open.side_effect = effects
        sleep = Mock()
        return opener, sleep

    def accepted(self):
        response = Mock()
        response.__enter__ = Mock(return_value=Mock(status=204))
        response.__exit__ = Mock(return_value=False)
        return response

    def test_exact_direct_post_and_no_metadata_lookup(self):
        opener, sleep = self.invoke([self.accepted()])
        NAMESPACE["dispatch"](SHA, "fixture", opener=opener, now=lambda: 100, sleep=sleep)
        opener.open.assert_called_once()
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, NAMESPACE["URL"])
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(json.loads(request.data), {"ref": "main", "inputs": {"operation": "release", "source_sha": SHA}})
        sleep.assert_not_called()

    def test_primary_rate_limit_reset_and_retry_after(self):
        for code, headers, delay in (
            (403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "160"}, 62),
            (429, {"Retry-After": "30"}, 32),
        ):
            with self.subTest(code=code):
                opener, sleep = self.invoke([self.rejected(code, headers), self.accepted()])
                NAMESPACE["dispatch"](SHA, "fixture", opener=opener, now=lambda: 100, sleep=sleep)
                self.assertEqual(opener.open.call_count, 2)
                self.assertEqual(opener.open.call_args_list[0].args[0].data, opener.open.call_args_list[1].args[0].data)
                sleep.assert_called_once_with(delay)

    def test_no_retry_for_ambiguous_or_unbounded_failure(self):
        for error in (
            self.rejected(403, {}),
            self.rejected(500, {"Retry-After": "30"}),
            self.rejected(302, {"Retry-After": "30"}),
            self.rejected(429, {"Retry-After": "99999"}),
            TimeoutError("uncertain"),
        ):
            with self.subTest(error=error):
                opener, sleep = self.invoke([error])
                with self.assertRaises(RuntimeError):
                    NAMESPACE["dispatch"](SHA, "fixture", opener=opener, now=lambda: 100, sleep=sleep)
                self.assertEqual(opener.open.call_count, 1)
                sleep.assert_not_called()

    def test_second_rate_limit_stops(self):
        headers = {"Retry-After": "1"}
        opener, sleep = self.invoke([self.rejected(429, headers), self.rejected(429, headers)])
        with self.assertRaises(RuntimeError):
            NAMESPACE["dispatch"](SHA, "fixture", opener=opener, now=lambda: 100, sleep=sleep)
        self.assertEqual(opener.open.call_count, 2)
        sleep.assert_called_once_with(3)


class PawnSignalDiscoveryTests(unittest.TestCase):
    def setUp(self):
        workflow = (ROOT / ".github/workflows/pawn-action-staging-discovery.yml").read_text()
        # Isolate the actual reviewed embedded Python, without network.
        body = workflow.split("          python3 - <<'PAWN_DISCOVERY_PY'\n", 1)[1].split("\n          PAWN_DISCOVERY_PY", 1)[0]
        self.namespace = {"__name__": "offline_discovery"}
        exec(compile(textwrap.dedent(body), "pawn-discovery", "exec"), self.namespace)
        self.sha = "a" * 40
        self.run_id = "123"
        self.sleep = Mock()

    def row(self, title, *, repo, workflow, event, status="completed", ident=1):
        return {"id": ident, "head_branch": "main", "event": event,
                "path": ".github/workflows/" + workflow, "repository": {"full_name": repo},
                "display_title": title, "status": status}

    def inventory(self, *rows):
        return {"total_count": len(rows), "workflow_runs": list(rows)}

    def decide(self, effects):
        reader = Mock(side_effect=effects)
        result = self.namespace["decide"](reader, sha=self.sha, run_id=self.run_id,
            completed="2026-12-17T14:00:00Z", source_token="source", infra_token="infra", sleep=self.sleep)
        return result, reader

    def test_existing_signal_does_not_read_infra_or_sleep(self):
        for status in ("queued", "in_progress", "completed"):
            signal = self.row(f"Pawn Action signal {self.sha} {self.run_id}",
                repo=self.namespace["SOURCE"], workflow=self.namespace["NOTIFIER"], event="workflow_run", status=status)
            result, reader = self.decide([self.inventory(signal)])
            self.assertEqual(result, "signal-observed")
            reader.assert_called_once()
            self.sleep.assert_not_called()

    def test_exact_publisher_observed_even_when_notification_missing(self):
        release = self.row(f"Pawn Action release {self.sha}", repo=self.namespace["INFRA"],
            workflow=self.namespace["PUBLISHER"], event="workflow_dispatch")
        result, reader = self.decide([self.inventory(), self.inventory(release)])
        self.assertEqual(result, "release-observed")
        self.assertEqual(reader.call_count, 2)
        self.sleep.assert_not_called()

    def test_missing_requires_two_complete_inventories(self):
        result, reader = self.decide([self.inventory()] * 4)
        self.assertEqual(result, "missing-signal")
        self.assertEqual(reader.call_count, 4)
        self.sleep.assert_called_once_with(45)
        for args in reader.call_args_list:
            self.assertEqual(args.args[3], "2026-12-17T13:55:00Z")

    def test_signal_appearing_during_grace_prevents_recovery(self):
        signal = self.row(f"Pawn Action signal {self.sha} {self.run_id}",
            repo=self.namespace["SOURCE"], workflow=self.namespace["NOTIFIER"], event="workflow_run")
        result, reader = self.decide([self.inventory(), self.inventory(), self.inventory(signal)])
        self.assertEqual(result, "signal-observed")
        self.assertEqual(reader.call_count, 3)

    def test_busy_or_uncorrelated_publisher_defers(self):
        for title, status, expected in (
            ("Pawn Action release " + "b"*40, "queued", "publisher-busy"),
            ("Pawn Action release " + "c"*32, "completed", "uncorrelated-release"),
            ("Pawn Action release 123456", "completed", "uncorrelated-release"),
        ):
            release = self.row(title, repo=self.namespace["INFRA"], workflow=self.namespace["PUBLISHER"],
                event="workflow_dispatch", status=status)
            self.assertEqual(self.decide([self.inventory(), self.inventory(release)])[0], expected)
        self.sleep.assert_not_called()

    def test_old_signal_and_incomplete_inventory_fail_safe(self):
        old = self.row("Signal staging after green main CI", repo=self.namespace["SOURCE"],
                       workflow=self.namespace["NOTIFIER"], event="workflow_run")
        self.assertEqual(self.decide([self.inventory(old)])[0], "uncorrelated-signal")
        with self.assertRaises(ValueError):
            self.decide([{"total_count": 101, "workflow_runs": []}])
        self.sleep.assert_not_called()

    def test_publisher_name_preserves_manual_correlation_and_exposes_sha(self):
        workflow = (ROOT / ".github/workflows/pawn-action-private-release.yml").read_text()
        self.assertIn("inputs.request_id || (inputs.operation == 'release' && inputs.source_sha) || github.run_id", workflow)
        recovery = (ROOT / ".github/workflows/pawn-action-staging-discovery.yml").read_text()
        self.assertIn("vars.SHADOWOPS_STAGING_AUTO_RELEASE == 'enabled'", recovery)
        self.assertIn("uses: ./.github/workflows/game-staging-signal.yml", recovery)
        self.assertNotIn("actions/checkout@", recovery)
        self.assertNotRegex(recovery, r"(?m)^\s+schedule\s*:")


if __name__ == "__main__":
    unittest.main()
