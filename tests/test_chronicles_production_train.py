"""Daily release train: exact staging accreditation, ordered fail-closed deployment."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import urllib.error
from unittest.mock import patch
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import chronicles_production_train as train
import chronicles_production_admission as admission
from chronicles_source_ci import AdmissionError

SHA = "a" * 40
OTHER = "b" * 40
TOKEN = "mock-read-write-actions-token"


class ReleaseTrainTests(unittest.TestCase):
    def test_automatic_window_checks_madrid_trigger_and_start_in_both_seasons(self):
        for day, utc in (("2026-10-22", "06"), ("2026-10-26", "07")):
            def instant(hour, minute):
                return train.datetime.fromisoformat(f"{day}T{hour}:{minute}:00+00:00")
            def record(created, **changes):
                return {"id": 20, "created_at": created.isoformat(),
                        "path": ".github/workflows/chronicles-production-train.yml",
                        "head_branch": "main", "repository": {"full_name": train.INFRA},
                        "event": "schedule", **changes}
            good = record(instant(utc, "00"))
            for changes in ({}, {"event": "workflow_dispatch",
                                "display_title": train.DAILY_EXTERNAL_TITLE}):
                calls = []
                def read(*args):
                    calls.append(args)
                    return {**good, **changes}
                train.admit_automatic_window(TOKEN, 20, now=instant(utc, "15"), call=read)
                self.assertEqual(calls, [("GET", f"repos/{train.INFRA}/actions/runs/20", TOKEN)])
            for when in (instant("00", "44"), instant("22", "44")):
                with self.assertRaisesRegex(admission.CandidateEvidenceError, "outside-start-window"):
                    train.admit_automatic_window(TOKEN, 20, now=when,
                        call=lambda *_: self.fail("no evidence read outside start window"))
            for bad in (record(instant(utc, "16")), record(instant("00", "44")),
                        {**good, "created_at": "2026-10-20T07:00:00Z"}):
                with self.assertRaisesRegex(admission.CandidateEvidenceError, "outside-trigger-window"):
                    train.admit_automatic_window(TOKEN, 20, now=instant(utc, "30"),
                                                 call=lambda *_: bad)
            with self.assertRaisesRegex(admission.CandidateEvidenceError, "invalid-run-identity"):
                train.admit_automatic_window(TOKEN, 20, now=instant(utc, "15"),
                                             call=lambda *_: {**good, "id": 21})

    def test_late_automatic_main_blocks_before_dedupe_or_promotion(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {"GITHUB_REPOSITORY": train.INFRA, "GITHUB_REF": "refs/heads/main",
                   "GITHUB_EVENT_NAME": "schedule", "GITHUB_RUN_ID": "20",
                   "GH_TOKEN": TOKEN, "RUNNER_TEMP": tmp,
                   "CHRONICLES_TRAIN_DEDUPE_ENABLED": "true"}
            with patch.dict(os.environ, env, clear=True), \
                 patch.object(train, "admit_automatic_window", side_effect=
                              admission.CandidateEvidenceError("automatic-window", "outside-start-window")), \
                 patch.object(train, "previous_daily_train") as dedupe, \
                 patch.object(train, "run") as promote:
                self.assertEqual(train.main(), 1)
            dedupe.assert_not_called()
            promote.assert_not_called()
            state = json.loads((Path(tmp) / "chronicles-production-train.json").read_text())
            self.assertEqual(state["evidence_reason"], "outside-start-window")
            self.assertIsNone(state["api_run"])
            self.assertIsNone(state["pages_run"])

    def test_schedule_is_eight_am_madrid_with_dst_and_no_push_trigger(self):
        path = ROOT / ".github/workflows/chronicles-production-train.yml"
        data = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
        self.assertEqual(data["on"]["schedule"],
                         [{"cron": "0 8 * * *", "timezone": "Europe/Madrid"}])
        self.assertNotIn("push", data["on"])
        self.assertIn("workflow_dispatch", data["on"])
        self.assertEqual(data["permissions"], {"contents": "read"})
        self.assertEqual(data["jobs"]["train"]["permissions"],
                         {"contents": "read", "actions": "write"})
        self.assertEqual(data["jobs"]["train"]["needs"], "contracts")
        self.assertIn("pull_request", data["on"])
        self.assertIn("test_chronicles_production_train.py",
                      str(data["jobs"]["contracts"]["steps"]))
        steps = data["jobs"]["train"]["steps"]
        self.assertIn("chronicles_production_train.py", str(steps))
        self.assertIn("environment", data["jobs"]["train"])
        self.assertEqual(data["jobs"]["train"]["environment"]["name"], "production")

    @patch.object(train, "admit_automatic_window", return_value=None)
    def test_external_scheduler_keeps_automatic_production_readiness_gate(self, _window):
        workflow = yaml.load(
            (ROOT / ".github/workflows/chronicles-production-train.yml").read_text(),
            Loader=yaml.BaseLoader,
        )
        self.assertEqual(workflow["on"]["workflow_dispatch"]["inputs"]["automated"]["default"], "false")
        self.assertEqual(workflow["on"]["workflow_dispatch"]["inputs"]["automated"]["type"], "boolean")
        automatic = workflow["jobs"]["train"]["env"]["CHRONICLES_TRAIN_AUTOMATED"]
        self.assertIn("github.event_name == 'schedule'", automatic)
        self.assertIn("inputs.automated == true", automatic)
        self.assertIn("inputs.automated", workflow["run-name"])
        for event, automatic, expected in (
            ("schedule", "false", True),
            ("workflow_dispatch", "true", True),
            ("workflow_dispatch", "false", False),
        ):
            with self.subTest(event=event, automatic=automatic):
                with tempfile.TemporaryDirectory() as tmp:
                    environ = {
                        "GITHUB_REPOSITORY": train.INFRA,
                        "GITHUB_REF": "refs/heads/main",
                        "GITHUB_EVENT_NAME": event,
                        "CHRONICLES_TRAIN_AUTOMATED": automatic,
                        "CHRONICLES_TRAIN_DEDUPE_ENABLED": "true",
                        "GITHUB_RUN_ID": "20",
                        "GH_TOKEN": TOKEN,
                        "RUNNER_TEMP": tmp,
                    }
                    def verify(*args, **kwargs):
                        self.assertEqual(kwargs["scheduled"], expected)
                        return {"source_sha": SHA, "result": "unchanged",
                                "api_run": None, "pages_run": None}
                    with patch.dict(os.environ, environ, clear=True), \
                         patch.object(train, "previous_daily_train", return_value=None) as dedupe, \
                         patch.object(train, "run", side_effect=verify):
                        self.assertEqual(train.main(), 0)
                    if expected:
                        dedupe.assert_called_once_with(TOKEN, 20)
                    else:
                        dedupe.assert_not_called()

    def test_external_scheduler_cannot_promote_until_dedupe_is_enabled(self):
        for enabled, pinned in (("false", ""), ("", ""), ("true", SHA)):
            with self.subTest(enabled=enabled, pinned=pinned), tempfile.TemporaryDirectory() as tmp:
                env = {
                    "GITHUB_REPOSITORY": train.INFRA,
                    "GITHUB_REF": "refs/heads/main",
                    "GITHUB_EVENT_NAME": "workflow_dispatch",
                    "CHRONICLES_TRAIN_AUTOMATED": "true",
                    "CHRONICLES_TRAIN_DEDUPE_ENABLED": enabled,
                    "CHRONICLES_TRAIN_SOURCE_SHA": pinned,
                    "GITHUB_RUN_ID": "20",
                    "GH_TOKEN": TOKEN,
                    "RUNNER_TEMP": tmp,
                }
                with patch.dict(os.environ, env, clear=True), \
                     patch.object(train, "previous_daily_train") as dedupe, \
                     patch.object(train, "run") as promote:
                    self.assertEqual(train.main(), 1)
                dedupe.assert_not_called()
                promote.assert_not_called()
                state = json.loads((Path(tmp) / "chronicles-production-train.json").read_text())
                self.assertEqual(state["stage"], "external-scheduler-admission")
                self.assertIsNone(state["api_run"])
                self.assertIsNone(state["pages_run"])

    @patch.object(train, "admit_automatic_window", return_value=None)
    def test_daily_dedup_is_opt_in_and_preserves_manual_hotfix(self, _window):
        workflow = yaml.load(
            (ROOT / ".github/workflows/chronicles-production-train.yml").read_text(),
            Loader=yaml.BaseLoader)
        self.assertIn("CHRONICLES_TRAIN_DEDUPE_ENABLED", workflow["jobs"]["train"]["env"])
        self.assertIn("'false'", workflow["jobs"]["train"]["env"]["CHRONICLES_TRAIN_DEDUPE_ENABLED"])
        original = {
            "GITHUB_REPOSITORY": train.INFRA, "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "schedule", "CHRONICLES_TRAIN_DEDUPE_ENABLED": "false",
            "GH_TOKEN": TOKEN, "GITHUB_RUN_ID": "20",
        }
        with tempfile.TemporaryDirectory() as tmp:
            original["RUNNER_TEMP"] = tmp
            with patch.dict(os.environ, original, clear=True), \
                 patch.object(train, "previous_daily_train",
                              side_effect=AssertionError("dedupe off")), \
                 patch.object(train, "run", return_value={"result": "unchanged"}):
                self.assertEqual(train.main(), 0)
            original.update({"GITHUB_EVENT_NAME": "workflow_dispatch",
                             "CHRONICLES_TRAIN_AUTOMATED": "false",
                             "CHRONICLES_TRAIN_DEDUPE_ENABLED": "true"})
            with patch.dict(os.environ, original, clear=True), \
                 patch.object(train, "previous_daily_train",
                              side_effect=AssertionError("manual hotfix skipped")), \
                 patch.object(train, "run", return_value={"result": "unchanged"}):
                self.assertEqual(train.main(), 0)

    @patch.object(train, "admit_automatic_window", return_value=None)
    def test_auto_daily_duplicate_succeeds_without_dispatching_any_child(self, _window):
        context = {
            "GITHUB_REPOSITORY": train.INFRA, "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "CHRONICLES_TRAIN_AUTOMATED": "true",
            "CHRONICLES_TRAIN_DEDUPE_ENABLED": "true",
            "GH_TOKEN": TOKEN, "GITHUB_RUN_ID": "20",
        }
        with tempfile.TemporaryDirectory() as tmp:
            context["RUNNER_TEMP"] = tmp
            with patch.dict(os.environ, context, clear=True), \
                 patch.object(train, "previous_daily_train", return_value=19) as dedupe, \
                 patch.object(train, "run", side_effect=AssertionError("no promotion")):
                self.assertEqual(train.main(), 0)
                dedupe.assert_called_once_with(TOKEN, 20)
            journal = json.loads((Path(tmp) / "chronicles-production-train.json").read_text())
            self.assertEqual(journal["result"], "duplicate-skip")
            self.assertEqual(journal["previous_run"], 19)
            self.assertIsNone(journal["api_run"])

    def test_earlier_successful_train_is_verified_by_actual_promotion_job(self):
        now = train.datetime.fromisoformat("2026-10-28T07:15:00+00:00")
        def record(id, when, event="schedule", result="success",
                   title="Chronicles train · 08:00 Madrid · schedule"):
            return {"id": id, "created_at": when, "path": ".github/workflows/chronicles-production-train.yml",
                    "event": event, "display_title": title, "head_branch": "main",
                    "repository": {"full_name": train.INFRA},
                    "status": "completed", "conclusion": result}
        previous = record(19, "2026-10-28T07:00:00Z", event="workflow_dispatch",
                          title=train.DAILY_EXTERNAL_TITLE)
        current = record(20, "2026-10-28T07:02:00Z")
        history = {"total_count": 3, "workflow_runs": [current, previous,
                   record(18, "2026-10-27T07:00:00Z")]}
        good_jobs = {"total_count": 1, "jobs": [{
            "name": train.DAILY_TRAIN_JOB, "status": "completed",
            "conclusion": "success",
            "steps": [{"name": train.DAILY_TRAIN_STEP, "status": "completed",
                       "conclusion": "success"}]}]}
        paths = []
        def call(method, path, token):
            self.assertEqual((method, token), ("GET", TOKEN))
            paths.append(path)
            return good_jobs if "/jobs?" in path else history
        self.assertEqual(train.previous_daily_train(TOKEN, 20, now=now, call=call), 19)
        self.assertEqual(paths, [train.DAILY_TRAIN_RUNS,
                                f"repos/{train.INFRA}/actions/runs/19/jobs?per_page=30"])
        history["total_count"] = 2
        history["workflow_runs"] = [current, record(18, "2026-10-27T07:00:00Z")]
        self.assertIsNone(train.previous_daily_train(TOKEN, 20, now=now, call=call))
        history["workflow_runs"] = [current, previous]
        with self.assertRaisesRegex(train.TrainError, "promotion step unverified"):
            train.previous_daily_train(
                TOKEN, 20, now=now,
                call=lambda method, path, token: (
                    {"total_count": 1, "jobs": [{"name": train.DAILY_TRAIN_JOB, "conclusion": "skipped"}]}
                    if "/jobs?" in path else history))
        for conclusion in ("failure", "cancelled", None):
            with self.subTest(conclusion=conclusion):
                history["workflow_runs"] = [current, {**previous, "conclusion": conclusion}]
                with self.assertRaisesRegex(train.TrainError, "previous automatic train"):
                    train.previous_daily_train(TOKEN, 20, now=now, call=call)

    def test_daily_dedup_counts_delayed_external_dispatch_as_real_promotion(self):
        now = train.datetime.fromisoformat("2026-10-28T17:15:00+00:00")
        current = {"id": 20, "created_at": "2026-10-28T17:02:00Z",
                   "path": ".github/workflows/chronicles-production-train.yml",
                   "head_branch": "main", "event": "schedule",
                   "repository": {"full_name": train.INFRA}}
        jobs = {"total_count": 1, "jobs": [{
            "name": train.DAILY_TRAIN_JOB, "status": "completed",
            "conclusion": "success",
            "steps": [{"name": train.DAILY_TRAIN_STEP, "status": "completed",
                       "conclusion": "success"}]}]}
        for created in ("2026-10-28T07:16:00Z", "2026-10-28T16:30:00Z"):
            previous = {**current, "id": 19, "created_at": created,
                        "event": "workflow_dispatch",
                        "display_title": train.DAILY_EXTERNAL_TITLE,
                        "status": "completed", "conclusion": "success"}
            history = {"total_count": 2, "workflow_runs": [current, previous]}
            def call(method, path, token):
                self.assertEqual(method, "GET")
                return jobs if "/jobs?" in path else history
            with self.subTest(created=created):
                self.assertEqual(train.previous_daily_train(TOKEN, 20, now=now, call=call), 19)
                previous["conclusion"] = "failure"
                with self.assertRaisesRegex(train.TrainError, "previous automatic train"):
                    train.previous_daily_train(TOKEN, 20, now=now, call=call)
                previous["display_title"] = "manual hotfix"
                self.assertIsNone(train.previous_daily_train(TOKEN, 20, now=now, call=call))

    def test_dedup_rejects_incomplete_or_untrusted_history(self):
        now = train.datetime.fromisoformat("2026-10-28T07:15:00+00:00")
        current = {"id": 20, "created_at": "2026-10-28T07:02:00Z",
                   "path": ".github/workflows/chronicles-production-train.yml",
                   "head_branch": "main", "event": "schedule",
                   "repository": {"full_name": train.INFRA}}
        for history in ([], [{**current, "id": 21}], [current, current],
                        [current, {**current, "id": 19, "created_at": "bad"}]):
            with self.subTest(history=history):
                with self.assertRaises(train.TrainError):
                    train.previous_daily_train(
                        TOKEN, 20, now=now,
                        call=lambda *_: {"total_count": len(history), "workflow_runs": history})
        self.assertIsNone(train.previous_daily_train(
            TOKEN, 20, now=now,
            call=lambda *_: {"total_count": 2, "workflow_runs": [
                current, {**current, "id": 19, "event": "workflow_dispatch",
                          "display_title": "manual hotfix"}]}))
        self.assertIsNone(train.previous_daily_train(
            TOKEN, 20, now=now,
            call=lambda *_: {"total_count": 2, "workflow_runs": [
                current, {"id": 22, "created_at": "bad"}]}))
        with self.assertRaisesRegex(train.TrainError, "history truncated"):
            train.previous_daily_train(
                TOKEN, 20, now=now,
                call=lambda *_: {"total_count": 31, "workflow_runs": [
                    {**current, "id": 50 - n} for n in range(30)]})

    def test_dedup_checks_pagination_and_complete_previous_job_evidence(self):
        now = train.datetime.fromisoformat("2026-10-28T07:15:00+00:00")
        current = {"id": 100, "created_at": "2026-10-28T07:02:00Z",
                   "path": ".github/workflows/chronicles-production-train.yml",
                   "head_branch": "main", "event": "schedule",
                   "repository": {"full_name": train.INFRA}}
        older = [{**current, "id": i, "created_at": "2026-10-27T07:00:00Z"}
                 for i in range(1, 30)]
        for total in (None, True, 0, 2, 31):
            with self.subTest(total=total), self.assertRaisesRegex(train.TrainError, "incomplete"):
                train.previous_daily_train(TOKEN, 100, now=now,
                    call=lambda *_: {"total_count": total, "workflow_runs": [current]})
        self.assertIsNone(train.previous_daily_train(TOKEN, 100, now=now,
            call=lambda *_: {"total_count": 31, "workflow_runs": [current] + older}))
        with self.assertRaisesRegex(train.TrainError, "truncated"):
            train.previous_daily_train(TOKEN, 100, now=now,
                call=lambda *_: {"total_count": 31, "workflow_runs": older + [current]})
        previous = {**current, "id": 99, "created_at": "2026-10-28T07:00:00Z",
                    "status": "completed", "conclusion": "success"}
        job = {"name": train.DAILY_TRAIN_JOB, "status": "completed",
               "conclusion": "success", "steps": [{"name": train.DAILY_TRAIN_STEP,
                   "status": "completed", "conclusion": "success"}]}
        def read(method, path, token):
            if "/jobs?" in path:
                return {"total_count": 2, "jobs": [job]}
            return {"total_count": 2, "workflow_runs": [current, previous]}
        with self.assertRaisesRegex(train.TrainError, "earlier train job evidence"):
            train.previous_daily_train(TOKEN, 100, now=now, call=read)

    def test_readonly_and_pr_runs_cannot_evict_pending_production_train(self):
        workflow = yaml.load(
            (ROOT / ".github/workflows/chronicles-production-train.yml").read_text(),
            Loader=yaml.BaseLoader)
        concurrency = workflow["concurrency"]
        self.assertEqual(concurrency["cancel-in-progress"], "false")
        self.assertEqual(
            concurrency["group"],
            "${{ (github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' "
            "&& inputs.dry_run != true)) && 'shadowops-chronicles-production-train' || "
            "format('shadowops-chronicles-production-train-readonly-{0}', github.run_id) }}",
        )
        self.assertNotIn("concurrency", workflow["jobs"]["contracts"])
        self.assertNotIn("concurrency", workflow["jobs"]["preflight"])

    def test_readonly_preflight_cannot_enter_mutating_train_job(self):
        path = ROOT / ".github/workflows/chronicles-production-train.yml"
        workflow = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
        jobs = workflow["jobs"]
        inputs = workflow["on"]["workflow_dispatch"]["inputs"]
        self.assertEqual(inputs["dry_run"]["type"], "boolean")
        self.assertEqual(inputs["dry_run"]["default"], "false")
        self.assertEqual(jobs["preflight"]["permissions"],
                         {"contents": "read", "actions": "read"})
        self.assertIn("inputs.dry_run == true", jobs["preflight"]["if"])
        self.assertIn("inputs.dry_run != true", jobs["train"]["if"])
        self.assertEqual(jobs["preflight"]["needs"], "contracts")
        self.assertNotIn("environment", jobs["preflight"])
        self.assertEqual(jobs["preflight"]["env"]["CHRONICLES_TRAIN_DRY_RUN"], "true")
        self.assertIn("chronicles_production_train.py", str(jobs["preflight"]["steps"]))

    def test_preflight_is_read_only_and_never_dispatches(self):
        observed = []
        def select(token, sha):
            observed.append(("admit", token, sha))
            return SHA
        def current(sha, token):
            observed.append(("inspect", sha, token))
            return False
        with patch.object(train, "dispatch", side_effect=AssertionError("no dispatch")):
            result = train.preflight(TOKEN, select=select, current=current,
                                     verify=lambda _: self.fail("not live in prod"),
                                     surface=lambda: observed.append(("public",)) or True)
        self.assertEqual(result["result"], "would-promote")
        self.assertEqual(result["source_sha"], SHA)
        self.assertIsNone(result["api_run"])
        self.assertEqual(observed, [("admit", TOKEN, ""), ("inspect", SHA, TOKEN),
                                    ("public",)])
        result = train.preflight(TOKEN, select=select,
                                 current=lambda *_: True, verify=lambda _: SHA)
        self.assertEqual(result["result"], "unchanged")
        with self.assertRaisesRegex(train.TrainError, "public game audit"):
            train.preflight(TOKEN, select=select,
                            current=lambda *_: True, verify=lambda _: OTHER)
        with self.assertRaisesRegex(train.TrainError, "production degraded"):
            train.preflight(TOKEN, select=select,
                            current=lambda *_: (_ for _ in ()).throw(
                                train.TrainError("production degraded")))

    def test_preflight_verifies_existing_production_when_candidate_differs(self):
        calls = []
        def verify_assets(**kwargs):
            self.assertEqual(kwargs, {"path": "/", "assets": b"/assets/",
                                      "manifest_path": None})
            calls.append("assets")
            return "ok"
        def api(name):
            calls.append(name)
            return True
        self.assertTrue(train.production_surface_ready(
            page=lambda: calls.append("page") or "ok",
            assets=verify_assets, api=api,
            sso=lambda: calls.append("sso") or True))
        self.assertEqual(calls, ["page", "assets", "health", "ready", "cors", "sso"])
        for condition in ("page", "assets", "api", "sso"):
            with self.subTest(condition=condition):
                self.assertFalse(train.production_surface_ready(
                    page=lambda: "tls_error" if condition == "page" else "ok",
                    assets=lambda **_: "broken" if condition == "assets" else "ok",
                    api=lambda _: condition != "api",
                    sso=lambda: condition != "sso"))
        progress = {}
        with patch.object(train, "dispatch", side_effect=AssertionError("no dispatch")):
            with self.assertRaisesRegex(train.TrainError, "current production surface unhealthy"):
                train.preflight(TOKEN, select=lambda *_: SHA,
                                current=lambda *_: False, surface=lambda: False,
                                progress=progress)
        self.assertEqual(progress["stage"], "existing-production-readiness")
        self.assertEqual(progress["source_sha"], SHA)
        with patch.object(train, "dispatch", side_effect=AssertionError("no dispatch")):
            result = train.preflight(
                TOKEN, select=lambda *_: SHA, current=lambda *_: True,
                verify=lambda _: SHA, surface=lambda: self.fail("no extra surface read"))
        self.assertEqual(result["result"], "unchanged")

    def test_staging_selection_uses_live_manifest_not_current_main(self):
        called = []
        def admit(sha, token):
            called.append((sha, token))
        self.assertEqual(
            train.select_sha(TOKEN, live=lambda: SHA,
                             gate=admit, api_build=lambda: SHA), SHA)
        self.assertEqual(called, [(SHA, TOKEN)])
        self.assertEqual(
            train.select_sha(TOKEN, pinned=OTHER, live=lambda: self.fail("live must not be read"),
                             gate=admit, api_build=lambda: self.fail("pinned source is historical")), OTHER)
        self.assertEqual(called[-1], (OTHER, TOKEN))
        for pinned in ("deadbeef", "x" * 40, "A" * 40):
            with self.subTest(pinned=pinned), self.assertRaises(train.TrainError):
                train.select_sha(TOKEN, pinned=pinned, live=lambda: SHA, gate=admit)
        with self.assertRaises(train.TrainError):
            train.select_sha("")

    def test_live_staging_api_drift_blocks_scheduled_candidate_before_admission(self):
        called = []
        for build in (None, OTHER):
            with self.subTest(public_api_build=build):
                with self.assertRaisesRegex(train.TrainError, "staging API live source"):
                    train.select_sha(
                        TOKEN, live=lambda: SHA, api_build=lambda: build,
                        gate=lambda *args: called.append(args),
                    )
        self.assertEqual(called, [])
        # A candidate that is not even a full SHA remains inadmissible.
        with self.assertRaisesRegex(train.TrainError, "live staging SHA invalid"):
            train.select_sha(TOKEN, live=lambda: "not-a-sha",
                             api_build=lambda: self.fail("invalid manifest"))
        # An explicit historical manual SHA uses the same trusted source CI
        # and staging receipts, but must not depend on the current live API.
        self.assertEqual(
            train.select_sha(TOKEN, pinned=OTHER,
                             api_build=lambda: self.fail("historical manual override"),
                             gate=lambda sha, token: called.append((sha, token))), OTHER)
        self.assertEqual(called, [(OTHER, TOKEN)])

    def test_train_staging_api_propagates_transient_reads_for_bounded_retry(self):
        from unittest.mock import Mock
        failure = urllib.error.HTTPError("https://invalid", 503, "private", {}, None)
        reader = Mock(side_effect=[failure, TimeoutError("private"), SHA])
        gate = Mock()
        with patch.object(train, "read_public_build", reader), \
                patch.object(admission.time, "sleep") as sleep:
            self.assertEqual(train.select_sha(TOKEN, live=lambda: SHA, gate=gate), SHA)
        self.assertEqual(reader.call_count, 3)
        self.assertTrue(all(c.kwargs == {"propagate_transport": True}
                            for c in reader.call_args_list))
        self.assertEqual([c.args for c in sleep.call_args_list], [(1,), (2,)])
        gate.assert_called_once_with(SHA, TOKEN)

    def test_train_staging_api_does_not_retry_known_drift_or_invalid_revision(self):
        from unittest.mock import Mock
        for value in (None, OTHER):
            reader = Mock(return_value=value)
            gate = Mock()
            with patch.object(train, "read_public_build", reader), \
                    patch.object(admission.time, "sleep") as sleep:
                with self.assertRaisesRegex(train.TrainError, "staging API live source SHA"):
                    train.select_sha(TOKEN, live=lambda: SHA, gate=gate)
            reader.assert_called_once_with(propagate_transport=True)
            sleep.assert_not_called()
            gate.assert_not_called()

    def test_transient_candidate_manifest_read_retries_without_weakening_gate(self):
        failure = urllib.error.HTTPError("https://secret.invalid", 503,
                                         "secret-provider-body", {}, None)
        from unittest.mock import Mock
        live = Mock(side_effect=[failure, TimeoutError("secret"), SHA])
        gate = Mock()
        with patch.object(admission.time, "sleep") as sleep:
            self.assertEqual(train.select_sha(TOKEN, live=live, gate=gate,
                                              api_build=lambda: SHA), SHA)
        self.assertEqual(live.call_count, 3)
        self.assertEqual([c.args for c in sleep.call_args_list], [(1,), (2,)])
        gate.assert_called_once_with(SHA, TOKEN)

    @patch.object(train, "admit_automatic_window", return_value=None)
    def test_candidate_http_403_is_not_retried_and_journal_is_redacted(self, _window):
        from unittest.mock import Mock
        secret = "secret-provider-url-and-body"
        live = Mock(side_effect=urllib.error.HTTPError(
            "https://invalid/" + secret, 403, secret, {}, None))
        gate = Mock()
        def fail(token, pinned, *, progress, scheduled):
            train.progress_stage(progress, "candidate-admission")
            return train.select_sha(token, live=live, gate=gate)
        with tempfile.TemporaryDirectory() as tmp:
            environ = {
                "GITHUB_REPOSITORY": train.INFRA,
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_EVENT_NAME": "schedule", "GITHUB_RUN_ID": "20",
                "GH_TOKEN": TOKEN,
                "RUNNER_TEMP": tmp,
                "CHRONICLES_TRAIN_DEDUPE_ENABLED": "false",
                "CHRONICLES_TRAIN_DRY_RUN": "false",
                "CHRONICLES_TRAIN_PAGES_ONLY": "false",
            }
            with patch.dict(os.environ, environ, clear=True), \
                    patch.object(train, "run", side_effect=fail), \
                    patch.object(admission.time, "sleep") as sleep, \
                    patch("sys.stderr") as stderr:
                self.assertEqual(train.main(), 1)
            sleep.assert_not_called()
            self.assertNotIn(secret, str(stderr.write.call_args_list))
            artifact = (Path(tmp) / "chronicles-production-train.json").read_text()
            self.assertNotIn(secret, artifact)
            state = json.loads(artifact)
            self.assertEqual(state["evidence_phase"], "staging-manifest")
            self.assertEqual(state["evidence_reason"], "http-403")
            self.assertIsNone(state["api_run"])
            self.assertIsNone(state["pages_run"])
        live.assert_called_once_with()
        gate.assert_not_called()

    def test_source_ci_transport_failure_is_attributed_and_retries_are_bounded(self):
        from unittest.mock import Mock
        read = Mock(return_value={"status": "ahead"})
        def failed_ci(*args):
            try:
                raise urllib.error.HTTPError("https://invalid", 429, "secret", {}, None)
            except urllib.error.HTTPError:
                raise AdmissionError("secret") from None
        ci = Mock(side_effect=failed_ci)
        with patch.object(admission.time, "sleep") as sleep:
            with self.assertRaisesRegex(admission.CandidateEvidenceError,
                                        "phase=source-ci reason=http-429"):
                admission.admit(SHA, TOKEN, read=read, source_ci=ci)
        self.assertEqual(ci.call_count, 3)
        self.assertEqual(sleep.call_count, 2)
        read.assert_called_once()

    def test_receipt_transport_failure_is_attributed_and_missing_receipt_is_not_retried(self):
        from unittest.mock import Mock
        def failing_read(path, token):
            if "/compare/" in path:
                return {"status": "ahead"}
            raise urllib.error.HTTPError("https://invalid", 502, "secret", {}, None)
        with patch.object(admission.time, "sleep"):
            with self.assertRaisesRegex(admission.CandidateEvidenceError,
                                        "phase=staging-receipt-api reason=http-502"):
                admission.admit(SHA, TOKEN, read=failing_read, source_ci=lambda *_: "ready")
        read = Mock(side_effect=[{"status": "ahead"}, {"total_count": 0, "artifacts": []}])
        with patch.object(admission.time, "sleep") as sleep:
            with self.assertRaisesRegex(admission.PromotionError, "Missing successful"):
                admission.admit(SHA, TOKEN, read=read, source_ci=lambda *_: "ready")
        sleep.assert_not_called()
        self.assertEqual(read.call_count, 2)

    @patch.object(train, "admit_automatic_window", return_value=None)
    def test_negative_candidate_verdicts_are_attributed_in_train_journal(self, _window):
        import contextlib
        import io
        for phase, reason in (
            ("source-ancestry", "not-on-main"),
            ("source-ci", "not-ready"),
            ("staging-receipt-api", "missing-receipt"),
            ("staging-receipt-pages", "missing-receipt"),
        ):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as tmp:
                def read(path, token):
                    return {"status": "diverged" if phase == "source-ancestry" else "ahead"}
                def receipt(sha, kind, token, read):
                    return phase != "staging-receipt-" + kind
                def run(token, pinned, *, progress, scheduled):
                    train.progress_stage(progress, "candidate-admission")
                    admission.admit(SHA, token, read=read,
                                    source_ci=lambda *_: "blocked" if phase == "source-ci" else "ready")
                environ = {
                    "GITHUB_REPOSITORY": train.INFRA,
                    "GITHUB_REF": "refs/heads/main",
                    "GITHUB_EVENT_NAME": "schedule", "GITHUB_RUN_ID": "20",
                    "GH_TOKEN": TOKEN, "RUNNER_TEMP": tmp,
                }
                stderr = io.StringIO()
                with patch.dict(os.environ, environ, clear=True), \
                        patch.object(train, "run", side_effect=run), \
                        patch.object(admission, "verified_receipt", side_effect=receipt), \
                        patch.object(admission.time, "sleep") as sleep, contextlib.redirect_stderr(stderr):
                    self.assertEqual(train.main(), 1)
                sleep.assert_not_called()
                state = json.loads((Path(tmp) / "chronicles-production-train.json").read_text())
                self.assertEqual(state["evidence_phase"], phase)
                self.assertEqual(state["evidence_reason"], reason)
                self.assertIsNone(state["api_run"])
                self.assertIsNone(state["pages_run"])
                self.assertIn(f"phase={phase} reason={reason}", stderr.getvalue())
                self.assertNotIn(TOKEN, stderr.getvalue())

    def test_unchanged_prod_only_skipped_if_receipts_and_api_are_healthy(self):
        self.assertFalse(train.deployed_sha(
            SHA, TOKEN, manifest=lambda: {"build": OTHER},
            probe=lambda _: self.fail("probe unnecessary"),
            receipt=lambda *args: self.fail("receipt unnecessary")))
        called = []
        self.assertTrue(train.deployed_sha(
            SHA, TOKEN, manifest=lambda: {"build": SHA},
            probe=lambda path: called.append(path) or True,
            receipt=lambda sha, kind, token: called.append(kind) or True))
        self.assertEqual(called, ["health", "ready", "cors", "production-api", "production-pages"])
        with self.assertRaisesRegex(train.TrainError, "not healthy"):
            train.deployed_sha(SHA, TOKEN, manifest=lambda: {"build": SHA},
                               probe=lambda p: p != "ready")
        with self.assertRaisesRegex(train.TrainError, "trusted receipts"):
            train.deployed_sha(SHA, TOKEN, manifest=lambda: {"build": SHA},
                               probe=lambda _: True, receipt=lambda *_: False)

    def test_dispatch_is_exact_sha_and_returns_correlated_run_id(self):
        calls = []
        def call(method, path, token, payload):
            calls.append((method, path, token, payload))
            return {"workflow_run_id": len(calls) + 10}
        self.assertEqual(train.dispatch("api", SHA, TOKEN, call=call), 11)
        self.assertEqual(train.dispatch("pages", SHA, TOKEN, call=call), 12)
        self.assertEqual([c[0] for c in calls], ["POST", "POST"])
        self.assertEqual(calls[0][3]["inputs"], {
            "action": "deploy", "environment": "production",
            "source_sha": SHA, "only_if_new": "false"})
        self.assertEqual(calls[1][3]["inputs"], {
            "environment": "production", "source_sha": SHA, "only_if_new": "false"})
        self.assertTrue(all(c[3]["ref"] == "main" and
                            c[3]["return_run_details"] is True for c in calls))
        with self.assertRaisesRegex(train.TrainError, "attributable"):
            train.dispatch("api", SHA, TOKEN, call=lambda *a: {})
        with self.assertRaises(train.TrainError):
            train.dispatch("foreign", SHA, TOKEN, call=call)

    def test_run_wait_rejects_wrong_job_or_failure(self):
        payload = {"id": 42, "path": ".github/workflows/" + train.API_WORKFLOW,
                   "event": "workflow_dispatch", "head_branch": "main",
                   "repository": {"full_name": train.INFRA},
                   "status": "completed", "conclusion": "success"}
        train.wait_run("api", 42, TOKEN, call=lambda *a: dict(payload), attempts=1)
        for changes in (
            {"conclusion": "failure"},
            {"path": ".github/workflows/other.yml"},
            {"event": "pull_request"},
            {"head_branch": "feature"},
            {"id": 41},
        ):
            with self.subTest(changes=changes), self.assertRaises(train.TrainError):
                train.wait_run("api", 42, TOKEN,
                               call=lambda *a: {**payload, **changes}, attempts=1)
        with self.assertRaisesRegex(train.TrainError, "timed out"):
            train.wait_run("api", 42, TOKEN,
                           call=lambda *a: {**payload, "status": "in_progress"},
                           sleep=lambda _: None, attempts=1)

    def test_child_run_eventual_visibility_retries_same_id_without_redispatch(self):
        payload = {"id": 42, "path": ".github/workflows/" + train.API_WORKFLOW,
                   "event": "workflow_dispatch", "head_branch": "main",
                   "repository": {"full_name": train.INFRA},
                   "status": "completed", "conclusion": "success"}
        missing = urllib.error.HTTPError(
            "https://api.github.com/actions/runs/42", 404, "Not Found", None, None)
        polls, sleeps = [], []
        def call(method, path, token):
            polls.append((method, path, token))
            if len(polls) <= 2:
                raise missing
            return payload
        train.wait_run("api", 42, TOKEN, call=call,
                       sleep=sleeps.append, attempts=4)
        self.assertEqual(len(polls), 3)
        self.assertEqual(len(set(polls)), 1)
        self.assertEqual(sleeps, [10, 10])

    def test_child_run_visibility_grace_is_bounded_and_fail_closed(self):
        def missing(code):
            return urllib.error.HTTPError(
                "https://api.github.com/actions/runs/42", code,
                "Unavailable", None, None)
        polls, sleeps = [], []
        def never_visible(method, path, token):
            polls.append(path)
            raise missing(404)
        with self.assertRaisesRegex(train.TrainError, "http=404"):
            train.wait_run("api", 42, TOKEN, call=never_visible,
                           sleep=sleeps.append, attempts=40)
        self.assertEqual(len(polls), 12)
        self.assertEqual(sleeps, [10] * 11)
        # Auth failures are not eventual-consistency 404s.
        for code in (401, 403, 302):
            with self.subTest(code=code):
                sleeps = []
                with self.assertRaisesRegex(train.TrainError, f"http={code}"):
                    train.wait_run("api", 42, TOKEN,
                                   call=lambda *_: (_ for _ in ()).throw(missing(code)),
                                   sleep=sleeps.append, attempts=40)
                self.assertEqual(sleeps, [])

    def test_child_poll_retries_transient_reads_without_redispatch(self):
        from unittest.mock import Mock
        payload = {"id": 42, "path": ".github/workflows/" + train.API_WORKFLOW,
                   "event": "workflow_dispatch", "head_branch": "main",
                   "repository": {"full_name": train.INFRA},
                   "status": "completed", "conclusion": "success"}
        def http(code):
            return urllib.error.HTTPError("https://invalid", code, "secret", {}, None)
        for error in (http(429), http(503), TimeoutError("secret"),
                      urllib.error.URLError("secret")):
            call = Mock(side_effect=[error, error, payload])
            sleeps = []
            train.wait_run("api", 42, TOKEN, call=call,
                           sleep=sleeps.append, attempts=5)
            self.assertEqual(sleeps, [10, 10])
            self.assertEqual(call.call_count, 3)
            self.assertTrue(all(c.args == ("GET",
                f"repos/{train.INFRA}/actions/runs/42", TOKEN)
                for c in call.call_args_list))
            call = Mock(side_effect=error)
            sleeps = []
            with self.assertRaisesRegex(train.TrainError, "evidence unavailable") as failure:
                train.wait_run("api", 42, TOKEN, call=call,
                               sleep=sleeps.append, attempts=40)
            self.assertNotIn("secret", str(failure.exception))
            self.assertEqual(call.call_count, 3)
            self.assertEqual(sleeps, [10, 10])

    def test_child_run_cannot_disappear_after_identity_verified(self):
        ok = {"id": 42, "path": ".github/workflows/" + train.API_WORKFLOW,
              "event": "workflow_dispatch", "head_branch": "main",
              "repository": {"full_name": train.INFRA},
              "status": "in_progress", "conclusion": None}
        polls, sleeps = [], []
        def vanishes(*_):
            polls.append(1)
            if len(polls) == 1:
                return ok
            raise urllib.error.HTTPError(
                "https://api.github.com/actions/runs/42", 404,
                "Not Found", None, None)
        with self.assertRaisesRegex(train.TrainError, "http=404"):
            train.wait_run("api", 42, TOKEN, call=vanishes,
                           sleep=sleeps.append, attempts=40)
        self.assertEqual(len(polls), 2)
        self.assertEqual(sleeps, [10])

    def test_same_sha_is_idempotent_no_dispatch(self):
        data = train.run(TOKEN, select=lambda *_: SHA, current=lambda *_: True,
                         start=lambda *a: self.fail("no rerun on unchanged prod"),
                         verify=lambda _: SHA)
        self.assertEqual(data["result"], "unchanged")
        self.assertIsNone(data["api_run"])
        with self.assertRaisesRegex(train.TrainError, "public game audit"):
            train.run(TOKEN, select=lambda *_: SHA, current=lambda *_: True,
                      start=lambda *a: self.fail("no rerun on unhealthy same SHA"),
                      verify=lambda _: OTHER)

    def test_scheduled_release_blocks_degraded_existing_production_before_api(self):
        for condition in (False, None):
            with self.subTest(condition=condition):
                progress = {}
                dispatched = []
                with self.assertRaisesRegex(train.TrainError, "before scheduled promotion"):
                    train.run(
                        TOKEN, select=lambda *_: SHA,
                        current=lambda *_: False,
                        scheduled=True, surface=lambda: condition,
                        start=lambda *args: dispatched.append(args),
                        progress=progress,
                    )
                self.assertEqual(dispatched, [])
                self.assertEqual(progress["source_sha"], SHA)
                self.assertEqual(progress["stage"], "existing-production-readiness")
                self.assertNotIn("api_run", progress)

    def test_scheduled_release_checks_current_production_before_dispatch(self):
        order = []
        def start(kind, sha, token):
            order.append("start-" + kind)
            return 51 if kind == "api" else 52
        result = train.run(
            TOKEN, select=lambda *_: SHA,
            current=lambda *_: False,
            scheduled=True,
            surface=lambda: order.append("production-health") or True,
            start=start,
            wait=lambda *args: None,
            receipt=lambda *args: None,
            probe=lambda *_: True,
            api_build=lambda: SHA,
            verify=lambda _: SHA,
        )
        self.assertEqual(result["result"], "promoted")
        self.assertEqual(order, ["production-health", "start-api", "start-pages"])

    def test_manual_hotfix_may_repair_degraded_production_explicitly(self):
        launches = []
        train.run(
            TOKEN, pinned=SHA, select=lambda *_: SHA,
            current=lambda *_: False,
            scheduled=False,
            surface=lambda: self.fail("manual hotfix must not be gated on old health"),
            start=lambda kind, *_: launches.append(kind) or len(launches),
            wait=lambda *_: None,
            receipt=lambda *_: None,
            probe=lambda *_: True,
            api_build=lambda: SHA,
            verify=lambda _: SHA,
        )
        self.assertEqual(launches, ["api", "pages"])

    def test_unchanged_scheduled_sha_uses_existing_complete_audit(self):
        actions = []
        state = {}
        result = train.run(
            TOKEN, select=lambda *_: SHA, current=lambda *_: True,
            scheduled=True,
            surface=lambda: self.fail("no secondary health check on unchanged SHA"),
            start=lambda *_: self.fail("no deployment"),
            verify=lambda *_: actions.append("full-audit") or SHA,
            progress=state,
        )
        self.assertEqual(result["result"], "unchanged")
        self.assertEqual(actions, ["full-audit"])
        self.assertEqual(state["stage"], "completed")

    def test_new_sha_orders_api_then_pages_and_public_audit(self):
        steps = []
        def start(kind, sha, token):
            steps.append("dispatch-" + kind)
            self.assertEqual((sha, token), (SHA, TOKEN))
            return 11 if kind == "api" else 12
        def wait(kind, run_id, token):
            steps.append("wait-" + kind)
        def receipt(sha, kind, token, run_id):
            self.assertEqual(run_id, 11 if kind == "api" else 12)
            steps.append("receipt-" + kind)
        def probe(path):
            steps.append("api-" + path)
            return True
        def verify(token):
            steps.append("final-audit")
            return SHA
        data = train.run(TOKEN, select=lambda *_: SHA, current=lambda *_: False,
                         start=start, wait=wait, receipt=receipt,
                         probe=probe, verify=verify,
                         api_build=lambda: steps.append("api-build") or SHA)
        self.assertEqual(data["result"], "promoted")
        self.assertEqual((data["api_run"], data["pages_run"]), (11, 12))
        self.assertEqual(steps, ["dispatch-api", "wait-api", "receipt-api",
                                 "api-health", "api-ready", "api-cors",
                                 "api-build", "dispatch-pages", "wait-pages", "receipt-pages",
                                 "final-audit"])

    def test_api_drift_blocks_pages_even_after_green_api_and_receipt(self):
        for live in (None, OTHER):
            actions = []
            state = {}
            def start(kind, sha, token):
                actions.append(kind)
                self.assertEqual(sha, SHA)
                return 42
            with self.subTest(live=live):
                with self.assertRaisesRegex(train.TrainError, "source SHA"):
                    train.run(TOKEN, select=lambda *_: SHA,
                              current=lambda *_: False,
                              start=start, wait=lambda *_: None,
                              receipt=lambda *_: None,
                              probe=lambda _: True, api_build=lambda: live,
                              verify=lambda _: SHA, progress=state)
                self.assertEqual(actions, ["api"])
                self.assertEqual(state["stage"], "api-public-ready")
                self.assertEqual(state["api_run"], 42)
                self.assertNotIn("pages_run", state)

    def test_new_child_receipt_requires_same_workflow_run(self):
        calls = []
        def receipt(sha, kind, token, *, expected_run_id=None):
            calls.append((sha, kind, token, expected_run_id))
            return expected_run_id == 123
        train.receipt_after(SHA, "api", TOKEN, 123,
                            receipt=receipt, sleep=lambda _: None)
        self.assertEqual(calls, [(SHA, "production-api", TOKEN, 123)])
        with self.assertRaisesRegex(train.TrainError, "no trusted"):
            train.receipt_after(SHA, "api", TOKEN, 124,
                                receipt=receipt, sleep=lambda _: None)
        self.assertEqual(len(calls), 7)
        for invalid in (None, -1, 0, True, "123"):
            with self.subTest(invalid=invalid), self.assertRaises(train.TrainError):
                train.receipt_after(SHA, "api", TOKEN, invalid,
                                    receipt=receipt, sleep=lambda _: None)

    def test_child_receipt_transport_retry_never_changes_expected_run_or_budget(self):
        from unittest.mock import Mock
        def http(code):
            return urllib.error.HTTPError("https://invalid", code, "private", {}, None)
        for error in (http(429), http(503), TimeoutError("private"),
                      urllib.error.URLError("private")):
            receipt = Mock(side_effect=[error, False, True])
            sleeps = []
            train.receipt_after(SHA, "api", TOKEN, 123, receipt=receipt,
                                sleep=sleeps.append)
            self.assertEqual(sleeps, [5, 5])
            self.assertEqual(receipt.call_count, 3)
            self.assertTrue(all(c.args == (SHA, "production-api", TOKEN)
                                and c.kwargs == {"expected_run_id": 123}
                                for c in receipt.call_args_list))
            receipt = Mock(side_effect=error)
            sleeps = []
            with self.assertRaisesRegex(train.TrainError, "receipt evidence unavailable") as failure:
                train.receipt_after(SHA, "api", TOKEN, 123, receipt=receipt,
                                    sleep=sleeps.append)
            self.assertNotIn("private", str(failure.exception))
            self.assertEqual(receipt.call_count, 6)
            self.assertEqual(sleeps, [5] * 5)
        for error in (http(403), admission.PromotionError("invalid evidence")):
            receipt = Mock(side_effect=error)
            sleeps = []
            with self.assertRaisesRegex(train.TrainError, "receipt evidence unavailable"):
                train.receipt_after(SHA, "api", TOKEN, 123, receipt=receipt,
                                    sleep=sleeps.append)
            receipt.assert_called_once()
            self.assertEqual(sleeps, [])

    def test_pages_only_recovery_has_an_explicit_manual_workflow_input(self):
        workflow = yaml.load(
            (ROOT / ".github/workflows/chronicles-production-train.yml").read_text(),
            Loader=yaml.BaseLoader,
        )
        inputs = workflow["on"]["workflow_dispatch"]["inputs"]
        self.assertEqual(inputs["pages_only"]["type"], "boolean")
        self.assertEqual(inputs["pages_only"]["default"], "false")
        self.assertIn("CHRONICLES_TRAIN_PAGES_ONLY",
                      workflow["jobs"]["preflight"]["env"])
        self.assertIn("CHRONICLES_TRAIN_PAGES_ONLY",
                      workflow["jobs"]["train"]["env"])
        self.assertNotIn("actions: write",
                         str(workflow["jobs"]["preflight"]["permissions"]))

    def test_existing_api_reuse_requires_sha_health_cors_and_trusted_receipt(self):
        checks = []
        def api_probe(name):
            checks.append(name)
            return True
        def receipt_probe(sha, kind, token):
            checks.append(kind)
            self.assertEqual((sha, token), (SHA, TOKEN))
            return kind == "production-api"
        self.assertTrue(train.reusable_production_api(
            SHA, TOKEN, probe=api_probe, api_build=lambda: SHA,
            receipt=receipt_probe))
        self.assertEqual(checks, ["health", "ready", "cors", "production-api"])
        for mismatch in (OTHER, None):
            with self.subTest(mismatch=mismatch):
                self.assertFalse(train.reusable_production_api(
                    SHA, TOKEN, probe=lambda _: self.fail("no probe on SHA mismatch"),
                    api_build=lambda: mismatch,
                    receipt=lambda *_: self.fail("no receipt on SHA mismatch")))
        for broken in ("health", "ready", "cors"):
            with self.subTest(broken=broken):
                self.assertFalse(train.reusable_production_api(
                    SHA, TOKEN, probe=lambda stage: stage != broken,
                    api_build=lambda: SHA,
                    receipt=lambda *_: self.fail("unhealthy API has no valid reuse")))
        self.assertFalse(train.reusable_production_api(
            SHA, TOKEN, probe=lambda _: True, api_build=lambda: SHA,
            receipt=lambda *_: False))
        self.assertFalse(train.reusable_production_api(
            "invalid", TOKEN,
            api_build=lambda: self.fail("reject malformed SHA before network")))

    def test_pages_only_preflight_is_read_only_and_can_repair_broken_frontend(self):
        actions = []
        result = train.preflight(
            TOKEN, pinned=SHA, pages_only=True, select=lambda *_: SHA,
            current=lambda *_: False,
            api_reusable=lambda sha, token: actions.append("api-evidence") or True,
            surface=lambda: self.fail("broken Pages must not block explicit repair"))
        self.assertEqual(result["result"], "would-recover-pages")
        self.assertEqual(actions, ["api-evidence"])
        with self.assertRaisesRegex(train.TrainError, "healthy exact-SHA"):
            train.preflight(
                TOKEN, pinned=SHA, pages_only=True, select=lambda *_: SHA,
                current=lambda *_: False, api_reusable=lambda *_: False,
                surface=lambda: self.fail("no frontend surface on Pages-only"))
        with self.assertRaisesRegex(train.TrainError, "explicit source SHA"):
            train.preflight(TOKEN, pages_only=True,
                            select=lambda *_: self.fail("no selection"))

    def test_pages_only_repair_does_not_require_existing_pages_manifest_or_receipt(self):
        from unittest.mock import Mock
        for failure in (train.TrainError("production manifest unavailable"),
                        train.TrainError("production serves same SHA without trusted receipts")):
            current = Mock(side_effect=failure)
            reusable = Mock(return_value=True)
            with self.subTest(failure=str(failure)):
                preflight = train.preflight(
                    TOKEN, pinned=SHA, pages_only=True, select=lambda *_: SHA,
                    current=current, api_reusable=reusable)
                self.assertEqual(preflight["result"], "would-recover-pages")
                dispatch = Mock(return_value=92)
                result = train.run(
                    TOKEN, pinned=SHA, pages_only=True, select=lambda *_: SHA,
                    current=current, api_reusable=reusable, start=dispatch,
                    wait=lambda *_: None, receipt=lambda *_: None,
                    probe=lambda _: True, api_build=lambda: SHA,
                    verify=lambda _: SHA)
                self.assertEqual(result["result"], "pages-recovered")
                self.assertIsNone(result["api_run"])
                dispatch.assert_called_once_with("pages", SHA, TOKEN)
                current.assert_not_called()
                self.assertEqual(reusable.call_count, 2)
                # The same missing evidence remains a hard stop in normal mode.
                dispatch.reset_mock()
                with self.assertRaises(train.TrainError):
                    train.run(TOKEN, select=lambda *_: SHA, current=current, start=dispatch)
                dispatch.assert_not_called()

    def test_explicit_pages_only_recovery_never_dispatches_api(self):
        steps = []
        progress = {}
        def start(kind, sha, token):
            self.assertEqual((kind, sha, token), ("pages", SHA, TOKEN))
            steps.append("pages-dispatched")
            return 92
        result = train.run(
            TOKEN, pinned=SHA, pages_only=True,
            select=lambda *_: SHA, current=lambda *_: False,
            api_reusable=lambda *_: steps.append("api-attested") or True,
            start=start, wait=lambda kind, *_: steps.append("pages-green"),
            receipt=lambda sha, kind, token, run: steps.append("pages-receipt"),
            probe=lambda name: steps.append(name) or True,
            api_build=lambda: steps.append("live-sha") or SHA,
            verify=lambda _: steps.append("full-audit") or SHA,
            progress=progress)
        self.assertEqual(steps, ["api-attested", "health", "ready", "cors",
                                 "live-sha", "pages-dispatched", "pages-green",
                                 "pages-receipt", "full-audit"])
        self.assertEqual(result, {"source_sha": SHA, "result": "pages-recovered",
                                  "api_run": None, "pages_run": 92})
        self.assertEqual(progress["result"], "pages-recovered")

    def test_pages_only_blocked_before_mutation_on_missing_api_evidence(self):
        for condition in (False, None):
            with self.subTest(condition=condition):
                progress = {}
                with self.assertRaisesRegex(train.TrainError, "healthy exact-SHA"):
                    train.run(TOKEN, pinned=SHA, pages_only=True,
                              select=lambda *_: SHA, current=lambda *_: False,
                              api_reusable=lambda *_: condition,
                              start=lambda *_: self.fail("no dispatch"),
                              progress=progress)
                self.assertEqual(progress["stage"], "existing-api-verification")
                self.assertNotIn("pages_run", progress)
        with self.assertRaisesRegex(train.TrainError, "manual"):
            train.run(TOKEN, pinned=SHA, pages_only=True, scheduled=True,
                      select=lambda *_: self.fail("no selection"))
        with self.assertRaisesRegex(train.TrainError, "explicit source SHA"):
            train.run(TOKEN, pages_only=True, select=lambda *_: self.fail("no selection"))

    def test_pages_only_main_requires_dispatch_non_automated_and_pinned_sha(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                "GITHUB_REPOSITORY": train.INFRA,
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GH_TOKEN": TOKEN, "RUNNER_TEMP": tmp,
                "CHRONICLES_TRAIN_PAGES_ONLY": "true",
                "CHRONICLES_TRAIN_SOURCE_SHA": SHA,
            }
            for override in (
                {"GITHUB_EVENT_NAME": "schedule"},
                {"CHRONICLES_TRAIN_AUTOMATED": "true"},
                {"CHRONICLES_TRAIN_SOURCE_SHA": ""},
                {"CHRONICLES_TRAIN_SOURCE_SHA": "bad"},
            ):
                with self.subTest(override=override), patch.dict(
                    os.environ, {**env, **override}, clear=True
                ), patch.object(train, "run",
                                side_effect=AssertionError("not dispatched")):
                    self.assertEqual(train.main(), 1)
            with patch.dict(os.environ, env, clear=True), patch.object(
                train, "run",
                return_value={"source_sha": SHA, "result": "pages-recovered",
                              "api_run": None, "pages_run": 92}
            ) as runner:
                self.assertEqual(train.main(), 0)
                self.assertTrue(runner.call_args.kwargs["pages_only"])
                self.assertFalse(runner.call_args.kwargs["scheduled"])

    def test_partial_api_success_is_journaled_before_pages_failure(self):
        stages = {"result": "blocked", "stage": "starting",
                  "source_sha": None, "api_run": None, "pages_run": None}
        actions = []
        def start(kind, sha, token):
            actions.append(kind)
            return 101 if kind == "api" else 102
        def wait(kind, run_id, token):
            if kind == "pages":
                raise train.TrainError("pages workflow failed")
        with self.assertRaisesRegex(train.TrainError, "pages workflow failed"):
            train.run(TOKEN, select=lambda *_: SHA, current=lambda *_: False,
                      start=start, wait=wait, receipt=lambda *_: None,
                      probe=lambda _: True, verify=lambda _: SHA,
                      api_build=lambda: SHA, progress=stages)
        self.assertEqual(actions, ["api", "pages"])
        self.assertEqual(stages["source_sha"], SHA)
        self.assertEqual(stages["api_run"], 101)
        self.assertEqual(stages["pages_run"], 102)
        self.assertEqual(stages["stage"], "pages-running")
        self.assertEqual(stages["result"], "blocked")

    def test_api_failure_records_api_id_without_dispatching_pages(self):
        stages = {}
        def failed_wait(kind, run_id, token):
            raise train.TrainError("API failed")
        with self.assertRaises(train.TrainError):
            train.run(TOKEN, select=lambda *_: SHA, current=lambda *_: False,
                      start=lambda kind, *_: 15, wait=failed_wait,
                      progress=stages)
        self.assertEqual(stages["stage"], "api-running")
        self.assertEqual(stages["api_run"], 15)
        self.assertNotIn("pages_run", stages)

    def test_progress_checkpoints_are_visible_before_dispatch_and_poll(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(
            os.environ, {"RUNNER_TEMP": tmp}, clear=True
        ):
            out = Path(tmp) / "chronicles-production-train.json"
            stages = []
            def start(kind, sha, token):
                state = json.loads(out.read_text())
                self.assertEqual(state["stage"], kind + "-dispatch")
                self.assertEqual(state["source_sha"], SHA)
                if kind == "pages":
                    self.assertEqual(state["api_run"], 101)
                    self.assertIsNone(state.get("pages_run"))
                stages.append(state["stage"])
                return 101 if kind == "api" else 102
            def wait(kind, run_id, token):
                state = json.loads(out.read_text())
                self.assertEqual(state["stage"], kind + "-running")
                self.assertEqual(state[kind + "_run"], run_id)
                stages.append(state["stage"])
                if kind == "pages":
                    raise KeyboardInterrupt()
            with self.assertRaises(KeyboardInterrupt):
                train.run(TOKEN, select=lambda *_: SHA, current=lambda *_: False,
                          start=start, wait=wait, receipt=lambda *_: None,
                          probe=lambda _: True, api_build=lambda: SHA,
                          progress={"result": "blocked", "api_run": None,
                                    "pages_run": None})
            self.assertEqual(stages, ["api-dispatch", "api-running",
                                      "pages-dispatch", "pages-running"])
            state = json.loads(out.read_text())
            self.assertEqual((state["api_run"], state["pages_run"]), (101, 102))
            self.assertFalse(out.with_suffix(".json.tmp").exists())
            self.assertNotIn(TOKEN, out.read_text())

    def test_failed_checkpoint_keeps_previous_valid_journal(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(
            os.environ, {"RUNNER_TEMP": tmp}, clear=True
        ):
            out = Path(tmp) / "chronicles-production-train.json"
            train.persist_progress({"stage": "api-running", "api_run": 101})
            with patch.object(Path, "replace", side_effect=OSError("disk unavailable")):
                train.persist_progress({"stage": "pages-running", "pages_run": 102})
            self.assertEqual(json.loads(out.read_text()),
                             {"stage": "api-running", "api_run": 101})

    def test_main_attributes_provider_errors_without_leaking_details(self):
        import contextlib
        import io
        for exc, reason, phase in (
            (urllib.error.HTTPError("https://secret.invalid", 503, "secret-body", {}, None),
             "http-503", "production-inspection"),
            (train.AuditError("sso_jwks"), "audit-rejected", "sso_jwks"),
            (train.AuditError("secret-body"), "audit-rejected", "internal"),
        ):
            with self.subTest(reason=reason, phase=phase), tempfile.TemporaryDirectory() as tmp:
                environ = {
                    "GITHUB_REPOSITORY": train.INFRA,
                    "GITHUB_REF": "refs/heads/main",
                    "GITHUB_EVENT_NAME": "workflow_dispatch",
                    "GH_TOKEN": TOKEN,
                    "RUNNER_TEMP": tmp,
                    "CHRONICLES_TRAIN_DRY_RUN": "false",
                    "CHRONICLES_TRAIN_AUTOMATED": "false",
                    "CHRONICLES_TRAIN_PAGES_ONLY": "false",
                    "CHRONICLES_TRAIN_DEDUPE_ENABLED": "false",
                }
                def fail(token, pinned, *, progress, scheduled):
                    train.progress_stage(progress, "production-inspection", source_sha=SHA)
                    raise exc
                stderr = io.StringIO()
                with patch.dict(os.environ, environ), patch.object(train, "run", side_effect=fail), contextlib.redirect_stderr(stderr):
                    self.assertEqual(train.main(), 1)
                state = json.loads((Path(tmp) / "chronicles-production-train.json").read_text())
                self.assertEqual(state["evidence_reason"], reason)
                self.assertEqual(state["stage"], "production-inspection")
                self.assertIn("phase=" + phase, stderr.getvalue())
                self.assertNotIn("secret", stderr.getvalue())
                self.assertIsNone(state["api_run"])
                self.assertIsNone(state["pages_run"])

    def test_main_persists_failed_journal_without_any_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            environ = {
                "GITHUB_REPOSITORY": train.INFRA,
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GH_TOKEN": "extremely-secret-token",
                "RUNNER_TEMP": tmp,
            }
            def fail(token, pinned, *, progress, scheduled):
                self.assertEqual(token, environ["GH_TOKEN"])
                self.assertFalse(scheduled)
                train.progress_stage(progress, "pages-running",
                                     source_sha=SHA, api_run=99, pages_run=100)
                raise train.TrainError("pages check failed")
            with patch.dict(os.environ, environ), patch.object(train, "run", side_effect=fail):
                self.assertEqual(train.main(), 1)
            artifact = json.loads((Path(tmp) / "chronicles-production-train.json").read_text())
            self.assertEqual(artifact, {
                "schema": 1, "result": "blocked", "stage": "pages-running",
                "source_sha": SHA, "api_run": 99, "pages_run": 100,
            })
            self.assertNotIn(environ["GH_TOKEN"], json.dumps(artifact))

    def test_preflight_failure_records_stage_and_uploads_artifact_always(self):
        path = ROOT / ".github/workflows/chronicles-production-train.yml"
        spec = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
        for job_name in ("train", "preflight"):
            names = [step for step in spec["jobs"][job_name]["steps"]
                     if step.get("uses") == "actions/upload-artifact@v4"]
            self.assertEqual(len(names), 1)
            self.assertEqual(names[0]["if"], "always()")
            self.assertEqual(names[0]["with"]["if-no-files-found"], "error")
        state = {}
        with self.assertRaisesRegex(train.TrainError, "admission failed"):
            train.preflight(TOKEN, select=lambda *_: (_ for _ in ()).throw(
                train.TrainError("admission failed")), progress=state)
        self.assertEqual(state["stage"], "candidate-admission")

    def test_failure_never_dispatches_pages(self):
        called = []
        def start(kind, *rest):
            called.append(kind)
            return 11
        for fail_at in ("wait", "receipt", "api"):
            called.clear()
            def wait(kind, *args):
                if fail_at == "wait":
                    raise train.TrainError("API failed")
            def receipt(*args):
                if fail_at == "receipt":
                    raise train.TrainError("no API receipt")
            def probe(*args):
                return fail_at != "api"
            with self.subTest(fail_at=fail_at), self.assertRaises(train.TrainError):
                train.run(TOKEN, select=lambda *_: SHA, current=lambda *_: False,
                          start=start, wait=wait, receipt=receipt,
                          probe=probe, verify=lambda _: SHA)
            self.assertEqual(called, ["api"])


if __name__ == "__main__":
    unittest.main()
