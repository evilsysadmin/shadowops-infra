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
    def fixture(self, current=None, secret=True, blob=None, owner=events.OWNER,
                moved=False, lost_write=False, project=PROJECT):
        calls = []
        writes = []
        head_reads = 0
        blob = "44e20a4481f60f0bbc97125027ca49821d6655dd" if blob is None else blob
        def run(args, **kwargs):
            nonlocal head_reads, current
            calls.append(args)
            if args[1:3] == ["api", "--hostname"]:
                endpoint = args[4]
                if endpoint == "user":
                    value = owner
                elif endpoint.endswith("/commits/main"):
                    head_reads += 1
                    value = "b" * 40 if moved and head_reads > 1 else SHA
                elif "/contents/" in endpoint:
                    self.assertTrue(endpoint.endswith("?ref=" + SHA))
                    self.assertEqual(args[-2:], ["--jq", ".sha"])
                    value = blob
                else:
                    raise AssertionError(args)
            elif args[1:3] == ["variable", "list"]:
                self.assertEqual(args[4], "github.com/" + events.OWNER + "/" + project)
                value = json.dumps([] if current is None else [{"name": events.VARIABLE, "value": current}])
            elif args[1:3] == ["secret", "list"]:
                self.assertEqual(args[4], "github.com/" + events.OWNER + "/" + project)
                value = json.dumps([{"name": events.SECRET}] if secret else [])
            elif args[1:3] == ["variable", "set"]:
                self.assertEqual(args[3], events.VARIABLE)
                self.assertEqual(args[-1], "github.com/" + events.OWNER + "/" + project)
                writes.append(args[5])
                if not lost_write:
                    current = args[5]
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

    def test_pawn_uses_the_reviewed_pilot_revision(self):
        # Infra #1079 squash commit, pinned by the replacement Pawn adapter #36.
        self.assertEqual(events.ROUTES["pawn-action"], (
            "67178752874ddd180d4f033345a5316afa15407d",
            ("Pawn Action · Godot / Web CI",),
        ))

    def test_enable_is_idempotent_and_does_not_claim_deploy(self):
        for current, expected in ((None, ["enabled"]), ("enabled", []), ("disabled", ["enabled"])):
            run, _, writes = self.fixture(current=current)
            report = events.operate(PROJECT, "events-enable", {}, runner=run)
            self.assertEqual(writes, expected)
            self.assertEqual(report["deployment"], "not-verified")
            self.assertEqual(report["handoff"], "not-verified")

    def test_unreviewed_blob_missing_secret_wrong_owner_and_moved_head_block_mutation(self):
        for options in ({"blob": "0"*40}, {"secret": False}, {"owner": "other"}, {"moved": True}):
            run, _, writes = self.fixture(**options)
            with self.assertRaises(onboarding.OnboardingError):
                events.operate(PROJECT, "events-enable", {}, runner=run)
            self.assertEqual(writes, [])

    def test_status_read_only_and_disable_independent_of_secret_or_adapter(self):
        run, _, writes = self.fixture(secret=False)
        self.assertFalse(events.operate(PROJECT, "events-status", {}, runner=run)["dispatch_secret_present"])
        self.assertEqual(writes, [])
        run, calls, writes = self.fixture(current="malformed", secret=False, blob="bad")
        events.operate(PROJECT, "events-disable", {}, runner=run)
        self.assertEqual(writes, ["disabled"])
        self.assertFalse(any("/contents/" in " ".join(call) or call[1:3] == ["secret", "list"] for call in calls))

    def test_exact_reviewed_blob_registry_and_failed_readback(self):
        self.assertEqual(set(events.ROUTES), set(events.ADAPTER_BLOBS))
        self.assertEqual(events.ADAPTER_BLOBS, {
            "football-of-matthias": {
                "44e20a4481f60f0bbc97125027ca49821d6655dd": "448ad13abcd798ac7437c48dea9a629c5f0a9998",
                "2b739db87123b1132d654fff607715b65aa838ea": "c9bd327059158798f417a6834eae72408a11ff6b",
            },
            "snooker-of-matthias": {"5f38dbc3c7253fb865d16ca8453d1445457813f1": "448ad13abcd798ac7437c48dea9a629c5f0a9998"},
            "pawn-action": {"b31e042c7861523923b98f580dbbed95ea609993": "67178752874ddd180d4f033345a5316afa15407d"},
            "matthias-bridge-squad": {"215f8567bd36d4bf7ec4cdc4b6d78e9e3ecf3df8": "a961201748dd50c325bd650a893c463ab5cc0c41"},
        })
        for mode, current in (("events-enable", None), ("events-disable", "malformed")):
            run, _, writes = self.fixture(current=current, lost_write=True)
            with self.assertRaisesRegex(onboarding.OnboardingError, "write not verified"):
                events.operate(PROJECT, mode, {}, runner=run)
            self.assertEqual(len(writes), 1)

    def test_football_rollout_reports_exact_matched_pin(self):
        for blob, pin in events.ADAPTER_BLOBS[PROJECT].items():
            for mode in ("events-status", "events-enable"):
                run, _, writes = self.fixture(blob=blob, current="enabled")
                report = events.operate(PROJECT, mode, {}, runner=run)
                self.assertEqual(report["adapter_blob"], blob)
                self.assertEqual(report["adapter_pin"], pin)
                self.assertEqual(writes, [])
        # An adapter reviewed for another project is not valid for Football.
        for other in ("pawn-action", "snooker-of-matthias", "matthias-bridge-squad"):
            for blob in events.ADAPTER_BLOBS[other]:
                run, _, writes = self.fixture(blob=blob)
                with self.assertRaises(onboarding.OnboardingError):
                    events.operate(PROJECT, "events-enable", {}, runner=run)
                self.assertEqual(writes, [])

    def test_bridge_squad_exact_adapter_status_and_enable(self):
        project = "matthias-bridge-squad"
        blob = "215f8567bd36d4bf7ec4cdc4b6d78e9e3ecf3df8"
        self.assertEqual(events.ROUTES[project], (
            "a961201748dd50c325bd650a893c463ab5cc0c41",
            ("Bridge Squad · browser tests (public Pages delivery disabled)",),
        ))
        run, _, writes = self.fixture(project=project, blob=blob)
        report = events.operate(project, "events-status", {}, runner=run)
        self.assertEqual(report["adapter_blob"], blob)
        self.assertEqual(report["adapter_pin"], "a961201748dd50c325bd650a893c463ab5cc0c41")
        self.assertEqual(report["handoff"], "not-verified")
        self.assertEqual(writes, [])
        report = events.operate(project, "events-enable", {}, runner=run)
        self.assertEqual(report["deployment"], "not-verified")
        self.assertEqual(writes, ["enabled"])
        for wrong in ("0" * 40, *events.ADAPTER_BLOBS[PROJECT]):
            run, _, writes = self.fixture(project=project, blob=wrong)
            with self.assertRaises(onboarding.OnboardingError):
                events.operate(project, "events-enable", {}, runner=run)
            self.assertEqual(writes, [])

    def test_ci_and_unregistered_project_are_blocked_before_provider_calls(self):
        run, calls, _ = self.fixture()
        for project, env in ((PROJECT, {"CI": "true"}), ("unregistered", {})):
            with self.assertRaises(onboarding.OnboardingError):
                events.operate(project, "events-enable", env, runner=run)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
