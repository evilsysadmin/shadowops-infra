import base64
import json
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_onboarding as onboarding
import project_staging_events as events

SHA = "a" * 40
PROJECT = "football-of-matthias"


class EventActivationTests(unittest.TestCase):
    def fixture(self, current=None, secret=True, pin=events.SHARED_PIN, owner=events.OWNER, moved=False, project=PROJECT):
        calls = []
        writes = []
        head_reads = 0
        workflows = events.ROUTES[project][1]
        adapter = "\n".join((
            "on:", "  workflow_run:",
            "    workflows: [" + ", ".join("'" + w + "'" for w in workflows) + "]",
            "    types: [completed]", "    branches: [main]", "jobs:", "  signal:",
            "    uses: " + events.INFRA + "/.github/workflows/game-staging-signal.yml@" + pin,
            "    secrets:", "      infra_actions_token: ${{ secrets.SHADOWOPS_INFRA_ACTIONS_TOKEN }}", "",
        ))
        def run(args, **kwargs):
            nonlocal head_reads
            calls.append(args)
            if args[1:3] == ["api", "--hostname"]:
                endpoint = args[4]
                if endpoint == "user":
                    value = owner
                elif endpoint.endswith("/commits/main"):
                    head_reads += 1
                    value = "b" * 40 if moved and head_reads > 1 else SHA
                elif "/contents/" in endpoint:
                    value = base64.b64encode(adapter.encode()).decode()
                else:
                    raise AssertionError(args)
            elif args[1:3] == ["variable", "list"]:
                value = json.dumps([] if current is None else [{"name": events.VARIABLE, "value": current}])
            elif args[1:3] == ["secret", "list"]:
                value = json.dumps([{"name": events.SECRET}] if secret else [])
            elif args[1:3] == ["variable", "set"]:
                self.assertEqual(args[3], events.VARIABLE)
                self.assertEqual(args[-1], events.OWNER + "/" + project)
                writes.append(args[5])
                value = ""
            else:
                raise AssertionError(args)
            return subprocess.CompletedProcess(args, 0, stdout=value, stderr="")
        return run, calls, writes

    def test_make_facade_keeps_onboarding_in_its_own_domain(self):
        root = Path(__file__).resolve().parents[1]
        dry = subprocess.run(
            ["make", "--no-print-directory", "--dry-run", "onboard-game",
             "PROJECT=football-of-matthias", "MODE=events-status"],
            cwd=root, capture_output=True, text=True, timeout=15, check=True,
        ).stdout
        self.assertIn("-f make/onboarding.mk onboard-game", dry)
        self.assertIn("scripts/project_onboarding_operator.py", dry)
        help_text = subprocess.run(
            ["make", "--no-print-directory", "onboard-game-help"],
            cwd=root, capture_output=True, text=True, timeout=15, check=True,
        ).stdout
        self.assertIn("events-status|events-enable|events-disable", help_text)
        production = subprocess.run(
            ["make", "--no-print-directory", "--dry-run", "identity-prod-mongo-start-plan"],
            cwd=root, capture_output=True, text=True, timeout=15, check=True,
        ).stdout
        self.assertNotIn("make/onboarding.mk", production)
        self.assertNotIn("project_onboarding_operator", production)

    def test_enable_is_idempotent_and_does_not_claim_deploy(self):
        for current, expected in ((None, ["enabled"]), ("enabled", []), ("disabled", ["enabled"])):
            run, _, writes = self.fixture(current=current)
            report = events.operate(PROJECT, "events-enable", {}, runner=run)
            self.assertEqual(writes, expected)
            self.assertEqual(report["deployment"], "not-verified")
            self.assertEqual(report["handoff"], "not-verified")

    def test_unreviewed_pin_missing_secret_wrong_owner_and_moved_head_block_mutation(self):
        for options in ({"pin": "0"*40}, {"secret": False}, {"owner": "other"}, {"moved": True}):
            run, _, writes = self.fixture(**options)
            with self.assertRaises(onboarding.OnboardingError):
                events.operate(PROJECT, "events-enable", {}, runner=run)
            self.assertEqual(writes, [])

    def test_pawn_admits_only_the_merged_opt_in_notifier(self):
        project = "pawn-action"
        merged_pin = "67178752874ddd180d4f033345a5316afa15407d"
        draft_pin = "a38071f9d28698a8c2f577bacad8e7db1d68e8d8"
        run, _, writes = self.fixture(project=project, pin=merged_pin)
        result = events.operate(project, "events-status", {}, runner=run)
        self.assertEqual(result["adapter_pin"], merged_pin)
        self.assertEqual(result["activation"], "unset")
        self.assertEqual(writes, [])
        run, _, writes = self.fixture(project=project, pin=draft_pin)
        with self.assertRaisesRegex(onboarding.OnboardingError, "no approved staging adapter"):
            events.operate(project, "events-enable", {}, runner=run)
        self.assertEqual(writes, [])

    def test_status_read_only_and_disable_independent_of_secret_or_adapter(self):
        run, _, writes = self.fixture(secret=False)
        self.assertFalse(events.operate(PROJECT, "events-status", {}, runner=run)["dispatch_secret_present"])
        self.assertEqual(writes, [])
        run, calls, writes = self.fixture(current="enabled", secret=False, pin="bad")
        events.operate(PROJECT, "events-disable", {}, runner=run)
        self.assertEqual(writes, ["disabled"])
        self.assertFalse(any("/contents/" in " ".join(call) or call[1:3] == ["secret", "list"] for call in calls))

    def test_ci_and_unregistered_project_are_blocked_before_provider_calls(self):
        run, calls, _ = self.fixture()
        for project, env in ((PROJECT, {"CI": "true"}), ("unregistered", {})):
            with self.assertRaises(onboarding.OnboardingError):
                events.operate(project, "events-enable", env, runner=run)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
