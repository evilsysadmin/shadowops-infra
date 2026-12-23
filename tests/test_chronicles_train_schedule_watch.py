"""An independent read-only check that the 08:00 Madrid train ran today."""
import json
import os
from datetime import date, datetime, timezone
from pathlib import Path
import sys
import unittest
import urllib.error
from unittest.mock import Mock, patch
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import chronicles_train_schedule_watch as watch

MADRID = ZoneInfo("Europe/Madrid")


def scheduled(created, **changes):
    data = {
        "id": 12345,
        "created_at": created,
        "event": "schedule",
        "path": watch.WORKFLOW,
        "head_branch": "main",
        "repository": {"full_name": watch.REPO},
        "status": "in_progress",
    }
    data.update(changes)
    return data


class Response:
    def __init__(self, url, data, status=200):
        self.url, self.data, self.status = url, data, status
    def __enter__(self):
        return self
    def __exit__(self, *_):
        return False
    def geturl(self):
        return self.url
    def read(self, size):
        return self.data[:size]


class TrainScheduleWatchTests(unittest.TestCase):
    def test_canary_requires_attributable_on_time_preflight_and_skipped_promotion(self):
        day = date(2026, 10, 26)
        run = scheduled("2026-10-26T07:00:30Z", id=314,
                        event="workflow_dispatch", display_title=watch.CANARY_TITLE,
                        status="completed", conclusion="success", run_attempt=1)
        preflight = {"name": watch.PREFLIGHT_JOB, "status": "completed",
                     "conclusion": "success", "steps": [{"name": watch.PREFLIGHT_STEP,
                         "status": "completed", "conclusion": "success"}]}
        promotion = {"name": watch.TRAIN_JOB, "status": "completed",
                     "conclusion": "skipped"}
        read = Mock(return_value=run)
        jobs = Mock(return_value=[preflight, promotion])
        watch.verify_canary(314, day, "token", read=read, jobs=jobs)
        read.assert_called_once_with(314, "token")
        jobs.assert_called_once_with(314, "token")
        self.assertIsNone(watch.scheduled_today([run],
            datetime(2026, 10, 26, 9, 15, tzinfo=MADRID)))
        for change in ({"id": 315}, {"display_title": "dry-run"},
                       {"display_title": watch.EXTERNAL_TITLE}, {"run_attempt": 2},
                       {"head_branch": "feature"}, {"conclusion": "failure"},
                       {"created_at": "2026-10-26T07:16:00Z"},
                       {"created_at": "2026-10-25T07:00:00Z"}):
            with self.subTest(change=change), self.assertRaises(watch.ScheduleError):
                watch.verify_canary(314, day, "token",
                    read=lambda *_: {**run, **change}, jobs=lambda *_: self.fail("no job read"))
        for bad in ([preflight], [preflight, {**promotion, "conclusion": "success"}],
                    [{**preflight, "steps": []}, promotion], [preflight, promotion, promotion]):
            with self.subTest(bad=bad), self.assertRaises(watch.ScheduleError):
                watch.verify_canary(314, day, "token", read=lambda *_: run, jobs=lambda *_: bad)

    def test_canary_cli_is_readonly_and_requires_manual_protected_main(self):
        env = {"GITHUB_REPOSITORY": watch.REPO, "GITHUB_REF": "refs/heads/main",
               "GITHUB_EVENT_NAME": "workflow_dispatch", "GH_TOKEN": "private",
               "CANARY_RUN_ID": "314", "CANARY_MADRID_DAY": "2026-10-26"}
        with patch.dict(os.environ, env, clear=True), patch.object(watch, "verify_canary") as verify:
            self.assertEqual(watch.canary_main(), 0)
            verify.assert_called_once_with(314, date(2026, 10, 26), "private")
        with patch.dict(os.environ, {**env, "GITHUB_EVENT_NAME": "pull_request"}, clear=True), \
                patch.object(watch, "verify_canary") as verify:
            self.assertEqual(watch.canary_main(), 1)
            verify.assert_not_called()

    def test_madrid_local_eight_summer_and_winter(self):
        summer = datetime(2026, 10, 22, 9, 15, tzinfo=MADRID)
        winter = datetime(2026, 10, 26, 9, 15, tzinfo=MADRID)
        self.assertEqual(watch.scheduled_today(
            [scheduled("2026-10-22T06:00:16Z")], summer), 12345)
        self.assertEqual(watch.scheduled_today(
            [scheduled("2026-10-26T07:00:16Z")], winter), 12345)
        self.assertIsNone(watch.scheduled_today(
            [scheduled("2026-10-22T06:00:16Z")], winter))
        # Backward-compatible existence helper sees queued jobs; the
        # daily watchdog separately requires completed success.
        self.assertEqual(watch.scheduled_today(
            [scheduled("2026-10-22T07:00:16Z", status="queued")], summer), 12345)

    def test_delayed_watchdog_uses_latest_elapsed_madrid_deadline(self):
        for day, expected, timely, late in (
            (22, 21, "2026-10-21T06:00:00Z", "2026-10-21T21:44:00Z"),
            (26, 25, "2026-10-25T07:00:00Z", "2026-10-25T22:44:00Z"),
        ):
            for hour, minute in ((0, 44), (8, 15), (9, 14)):
                with self.subTest(day=day, hour=hour, minute=minute):
                    now = datetime(2026, 10, day, hour, minute, tzinfo=MADRID)
                    cutoff = watch.latest_due_observation(now.astimezone(timezone.utc))
                    self.assertEqual(cutoff.date(), date(2026, 10, expected))
                    good = scheduled(timely, status="completed", conclusion="success")
                    delayed = scheduled(late, status="completed", conclusion="success")
                    self.assertEqual(watch.completed_train_today([good], cutoff), 12345)
                    with self.assertRaisesRegex(watch.ScheduleError, "^LATE$"):
                        watch.completed_train_today([delayed], cutoff)
                    with self.assertRaisesRegex(watch.ScheduleError, "^NOT_OBSERVED$"):
                        watch.completed_train_today([], cutoff)
                    with self.assertRaisesRegex(watch.ScheduleError, "^FAILED$"):
                        watch.completed_train_today([{**good, "conclusion": "failure"}], cutoff)
            deadline = datetime(2026, 10, day, 9, 15, tzinfo=MADRID)
            self.assertEqual(watch.latest_due_observation(deadline), deadline)
            with self.assertRaisesRegex(watch.ScheduleError, "^NOT_OBSERVED$"):
                watch.completed_train_today([good], deadline)
        with self.assertRaises(watch.ScheduleError):
            watch.latest_due_observation(datetime(2026, 10, 26, 9, 15))

    def test_daily_job_requires_completed_green_train_not_only_a_run_id(self):
        now = datetime(2026, 10, 22, 9, 15, tzinfo=MADRID)
        base = scheduled("2026-10-22T06:00:16Z", status="completed",
                         conclusion="success")
        self.assertEqual(watch.completed_train_today([base], now), 12345)
        for state, conclusion, marker in (
            ("queued", None, "INCOMPLETE"),
            ("in_progress", None, "INCOMPLETE"),
            ("waiting", None, "INCOMPLETE"),
            ("completed", "failure", "FAILED"),
            ("completed", "cancelled", "FAILED"),
            ("completed", "skipped", "FAILED"),
            ("completed", None, "FAILED"),
        ):
            with self.subTest(state=state, conclusion=conclusion):
                with self.assertRaisesRegex(watch.ScheduleError, marker):
                    watch.completed_train_today(
                        [scheduled("2026-10-22T06:00:16Z",
                                   status=state, conclusion=conclusion)], now)
        with self.assertRaisesRegex(watch.ScheduleError, "NOT_OBSERVED"):
            watch.completed_train_today([], now)

    def test_late_native_success_does_not_meet_madrid_trigger_slo(self):
        for day, timely, late, boundary in (
            (22, "2026-10-22T06:00:00Z", "2026-10-22T16:05:35Z",
             "2026-10-22T06:15:00Z"),
            (26, "2026-10-26T07:00:00Z", "2026-10-26T16:05:35Z",
             "2026-10-26T07:15:00Z"),
        ):
            now = datetime(2026, 10, day, 19, 0, tzinfo=MADRID)
            delayed = scheduled(late, id=24, status="completed",
                                conclusion="success")
            with self.subTest(day=day):
                # Delivery was observed, but punctuality is independently red.
                self.assertEqual(watch.scheduled_today([delayed], now), 24)
                with self.assertRaisesRegex(watch.ScheduleError, "^LATE$"):
                    watch.completed_train_today([delayed], now)
                for created in (timely, boundary):
                    earlier = scheduled(created, id=23, status="completed",
                                        conclusion="success")
                    self.assertEqual(watch.completed_train_today([earlier, delayed], now), 24)
                delayed["conclusion"] = "failure"
                with self.assertRaisesRegex(watch.ScheduleError, "^FAILED$"):
                    watch.completed_train_today([delayed], now)

    def test_main_reports_late_without_checking_child_jobs(self):
        env = {"GITHUB_REPOSITORY": watch.REPO, "GITHUB_REF": "refs/heads/main",
               "GITHUB_EVENT_NAME": "schedule", "GH_TOKEN": "private-test-token"}
        with patch.dict(os.environ, env, clear=True), \
                patch.object(watch, "fetch_runs", return_value=[]), \
                patch.object(watch, "fetch_external_runs", return_value=[]), \
                patch.object(watch, "completed_train_today",
                             side_effect=watch.ScheduleError("LATE")), \
                patch.object(watch, "fetch_train_jobs") as jobs, \
                patch("sys.stderr") as stderr:
            self.assertEqual(watch.main(), 1)
        jobs.assert_not_called()
        self.assertIn("CHRONICLES_TRAIN_SCHEDULE_LATE", str(stderr.write.call_args_list))

    def test_latest_scheduled_run_takes_precedence_over_earlier_success(self):
        now = datetime(2026, 10, 22, 9, 15, tzinfo=MADRID)
        earlier = scheduled("2026-10-22T06:00:00Z", id=23,
                            status="completed", conclusion="success")
        later = scheduled("2026-10-22T06:02:00Z", id=24,
                          status="completed", conclusion="failure")
        with self.assertRaisesRegex(watch.ScheduleError, "FAILED"):
            watch.completed_train_today([earlier, later], now)
        self.assertEqual(watch.scheduled_today([later, earlier], now), 24)
        later["conclusion"] = "success"
        self.assertEqual(watch.completed_train_today([earlier, later], now), 24)
        # Source labels alone aren't enough: reject scheduled events from
        # other repositories even when the claimed conclusion is success.
        later["repository"] = {"full_name": "another/infra"}
        self.assertEqual(watch.completed_train_today([earlier, later], now), 23)

    def test_external_schedule_is_accepted_only_with_trusted_title_and_early_slot(self):
        now = datetime(2026, 10, 26, 9, 15, tzinfo=MADRID)
        external = scheduled(
            "2026-10-26T07:00:30Z", event="workflow_dispatch",
            display_title=watch.EXTERNAL_TITLE,
            status="completed", conclusion="success", id=314,
        )
        self.assertEqual(watch.completed_train_today([external], now), 314)
        native = scheduled(
            "2026-10-26T07:00:00Z", id=312,
            status="completed", conclusion="failure",
        )
        self.assertEqual(watch.completed_train_today([native, external], now), 314)
        for fake in (
            {**external, "display_title": "Chronicles train · manual"},
            {**external, "display_title": None},
            {**external, "head_branch": "untrusted"},
            {**external, "repository": {"full_name": "untrusted/repo"}},
            {**external, "created_at": "2026-10-26T07:16:00Z"},
            {**external, "created_at": "2026-10-25T07:00:00Z"},
        ):
            with self.subTest(fake=fake):
                self.assertIsNone(watch.scheduled_today([fake], now))
        failing = {**external, "conclusion": "failure", "id": 315}
        with self.assertRaisesRegex(watch.ScheduleError, "FAILED"):
            watch.completed_train_today([external, failing], now)

    def test_external_runs_are_read_from_fixed_authenticated_readonly_endpoint(self):
        external = scheduled(
            "2026-10-26T07:00:00Z", event="workflow_dispatch",
            display_title=watch.EXTERNAL_TITLE,
        )
        payload = json.dumps({"total_count": 1, "workflow_runs": [external]}).encode()
        calls = []
        def opener(request, timeout):
            calls.append((request, timeout))
            return Response(watch.EXTERNAL_URL, payload)
        self.assertEqual(watch.fetch_external_runs("read-token", opener=opener),
                         [external])
        request, timeout = calls[0]
        self.assertEqual(timeout, 15)
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(request.full_url, watch.EXTERNAL_URL)
        self.assertEqual(request.get_header("Authorization"), "Bearer read-token")
        self.assertIn("event=workflow_dispatch", watch.EXTERNAL_URL)
        with self.assertRaises(watch.ScheduleError):
            watch.fetch_external_runs(
                "read-token",
                opener=lambda *_args, **_kwargs: Response(watch.URL, payload))

    def test_missing_old_early_future_or_forged_schedule_fails_closed(self):
        now = datetime(2026, 10, 22, 9, 15, tzinfo=MADRID)
        for case in (
            scheduled("2026-10-21T06:00:00Z"),
            scheduled("2026-10-22T04:00:00Z"),
            scheduled("2026-10-22T08:00:00Z"),
            scheduled("2026-10-22T06:00:00Z", event="workflow_dispatch"),
            scheduled("2026-10-22T06:00:00Z", path=".github/workflows/other.yml"),
            scheduled("2026-10-22T06:00:00Z", head_branch="feature"),
            scheduled("2026-10-22T06:00:00Z",
                      repository={"full_name": "untrusted/infra"}),
            scheduled("2026-10-22T06:00:00Z", id=True),
            scheduled("2026-10-22T06:00:00Z", id=0),
            scheduled("garbled"),
            scheduled("2026-10-22T06:00:00"),
            {},
            None,
        ):
            with self.subTest(case=case):
                self.assertIsNone(watch.scheduled_today([case], now))
        with self.assertRaises(watch.ScheduleError):
            watch.scheduled_today([], datetime(2026, 10, 22, 9, 15))

    def test_completed_workflow_cannot_hide_skipped_or_failed_promotion_job(self):
        def job(**overrides):
            base = {
                "name": watch.TRAIN_JOB,
                "status": "completed",
                "conclusion": "success",
                "steps": [{"name": watch.TRAIN_STEP, "status": "completed",
                           "conclusion": "success"}],
            }
            base.update(overrides)
            return base
        self.assertTrue(watch.train_job_succeeded([job()]))
        for invalid in (
            [], [job(status="queued")], [job(conclusion="skipped")],
            [job(conclusion="failure")], [job(steps=[])],
            [job(steps=[{"name": watch.TRAIN_STEP, "status": "completed",
                          "conclusion": "skipped"}])],
            [job(name="Release train offline contracts")],
            [job(), job()],
            [None, {"name": watch.TRAIN_JOB}],
        ):
            with self.subTest(jobs=invalid):
                self.assertFalse(watch.train_job_succeeded(invalid))

    def test_child_jobs_are_read_from_fixed_api_without_mutations(self):
        run_id = 123456
        url = (f"https://api.github.com/repos/{watch.REPO}/actions/runs/"
               f"{run_id}/jobs?per_page=100")
        jobs = [{"name": watch.TRAIN_JOB, "status": "completed",
                 "conclusion": "success", "steps": []}]
        payload = json.dumps({"total_count": 1, "jobs": jobs}).encode()
        observed = []
        def opener(req, timeout):
            observed.append((req, timeout))
            return Response(url, payload)
        self.assertEqual(watch.fetch_train_jobs(run_id, "read-token", opener=opener), jobs)
        request, timeout = observed[0]
        self.assertEqual(timeout, 15)
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(request.full_url, url)
        self.assertEqual(request.get_header("Authorization"), "Bearer read-token")
        self.assertNotIn("Cookie", request.headers)
        for invalid in (True, -1, 0, "123456"):
            with self.subTest(run_id=invalid), self.assertRaises(watch.ScheduleError):
                watch.fetch_train_jobs(invalid, "read-token", opener=opener)
        for data, redirect in (
            (payload, "https://other.example/jobs"),
            (b"{}" , url),
            (b"{bad", url),
            (json.dumps({"total_count": 101, "jobs": jobs}).encode(), url),
            (json.dumps({"total_count": 2, "jobs": jobs}).encode(), url),
            (json.dumps({"jobs": jobs}).encode(), url),
            (b" " * 512001, url),
        ):
            with self.subTest(data_len=len(data), redirect=redirect):
                with self.assertRaises((watch.ScheduleError, ValueError)):
                    watch.fetch_train_jobs(
                        run_id, "read-token",
                        opener=lambda *_args, **_kwargs: Response(redirect, data))

    @patch.object(watch, "fetch_external_runs", return_value=[])
    def test_main_rejects_green_workflow_with_skipped_train_job(self, _external_mock):
        env = {"GITHUB_REPOSITORY": watch.REPO, "GITHUB_REF": "refs/heads/main",
               "GITHUB_EVENT_NAME": "schedule", "GH_TOKEN": "private-test-token"}
        with patch.dict(os.environ, env, clear=True):
            with patch.object(watch, "fetch_runs", return_value=[{}]), \
                 patch.object(watch, "completed_train_today", return_value=42), \
                 patch.object(watch, "fetch_train_jobs", return_value=[
                    {"name": watch.TRAIN_JOB, "status": "completed",
                     "conclusion": "skipped", "steps": []}]):
                self.assertEqual(watch.main(), 1)
            with patch.object(watch, "fetch_runs", return_value=[{}]), \
                 patch.object(watch, "completed_train_today", return_value=42), \
                 patch.object(watch, "fetch_train_jobs", return_value=[
                    {"name": watch.TRAIN_JOB, "status": "completed",
                     "conclusion": "success",
                     "steps": [{"name": watch.TRAIN_STEP, "status": "completed",
                                "conclusion": "success"}]}]):
                self.assertEqual(watch.main(), 0)

    def test_watchdog_transient_get_errors_are_bounded_and_redacted(self):
        req = watch.urllib.request.Request(watch.URL,
                                          headers={"Authorization": "Bearer private"})
        def http(code):
            return urllib.error.HTTPError(watch.URL, code, "secret", {}, None)
        good = Response(watch.URL, b'{"total_count":0,"workflow_runs":[]}')
        for error in (http(429), http(502), TimeoutError("secret"),
                      urllib.error.URLError("secret")):
            opener = Mock(side_effect=[error, error, good])
            sleep = Mock()
            self.assertEqual(watch._read_evidence(req, opener, 256000, sleep=sleep),
                             {"total_count": 0, "workflow_runs": []})
            self.assertEqual(opener.call_count, 3)
            self.assertEqual([c.args for c in sleep.call_args_list], [(1,), (2,)])
            self.assertTrue(all(c.args[0] is req for c in opener.call_args_list))
            opener = Mock(side_effect=error)
            with self.assertRaisesRegex(watch.ScheduleError, "provider evidence unavailable") as failure:
                watch._read_evidence(req, opener, 256000, sleep=Mock())
            self.assertEqual(opener.call_count, 3)
            self.assertNotIn("secret", str(failure.exception))
        for code in (302, 401, 403, 404):
            opener = Mock(side_effect=http(code))
            sleep = Mock()
            with self.assertRaises(watch.ScheduleError):
                watch._read_evidence(req, opener, 256000, sleep=sleep)
            opener.assert_called_once()
            sleep.assert_not_called()

    def test_watchdog_default_transport_rejects_redirects(self):
        req = watch.urllib.request.Request(watch.URL,
                                          headers={"Authorization": "Bearer private"})
        with patch.object(watch.urllib.request, "build_opener") as builder:
            watch._open_no_redirect(req, timeout=15)
            handler = builder.call_args.args[0]
            self.assertIsNone(handler.redirect_request(
                req, None, 302, "", {}, "https://foreign.invalid"))
            builder.return_value.open.assert_called_once_with(req, timeout=15)

    def test_request_is_exact_origin_read_only_and_bounded(self):
        record = scheduled("2026-10-22T06:02:00Z")
        payload = json.dumps({"total_count": 1, "workflow_runs": [record]}).encode()
        calls = []
        def opener(request, timeout):
            calls.append((request, timeout))
            return Response(watch.URL, payload)
        self.assertEqual(watch.fetch_runs("fake-read-token", opener=opener), [record])
        request, timeout = calls[0]
        self.assertEqual(timeout, 15)
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(request.full_url, watch.URL)
        self.assertEqual(request.get_header("Authorization"), "Bearer fake-read-token")
        self.assertNotIn("Cookie", request.headers)
        self.assertEqual(watch.URL.count("event=schedule"), 1)
        with self.assertRaises(watch.ScheduleError):
            watch.fetch_runs("", opener=opener)

        for bad in (
            Response("https://evil.example/actions/runs", payload),
            Response(watch.URL, payload, status=503),
            Response(watch.URL, b"{broken"),
            Response(watch.URL, b"{}"),
            Response(watch.URL, json.dumps({"workflow_runs": [{}] * 11}).encode()),
            Response(watch.URL, b" " * 256001),
        ):
            with self.subTest(url=bad.url, size=len(bad.data)):
                def open_bad(*_args, **_kwargs):
                    return bad
                with self.assertRaises((watch.ScheduleError, ValueError)):
                    watch.fetch_runs("fake-read-token", opener=open_bad)

    def test_truncated_history_uses_the_previous_local_day_before_the_deadline(self):
        observation = watch.latest_due_observation(
            datetime(2026, 10, 26, 1, 0, tzinfo=MADRID))
        latest = scheduled("2026-10-25T07:00:00Z", id=100)
        older = [scheduled("2026-10-24T06:00:00Z", id=i) for i in range(1, 10)]
        same_day = [scheduled("2026-10-25T07:00:00Z", id=i) for i in range(1, 10)]

        def read(total, runs):
            payload = json.dumps({"total_count": total, "workflow_runs": runs}).encode()
            return watch.fetch_runs(
                "test-token", opener=lambda *_args, **_kwargs: Response(watch.URL, payload),
                observation=observation)

        self.assertIn("branch=main", watch.EXTERNAL_URL)
        self.assertEqual(read(11, [latest] + older), [latest] + older)
        for total, runs in (
            (11, [latest] + same_day),
            (11, older + [latest]),
            (2, [latest, latest]),
            (2, [latest]),
            (True, [latest]),
        ):
            with self.subTest(total=total), self.assertRaises(watch.ScheduleError):
                read(total, runs)

    def test_schedule_watcher_is_separate_read_only_job(self):
        src = (Path(__file__).resolve().parents[1] /
               ".github/workflows/chronicles-production-audit.yml").read_text()
        self.assertIn("  schedule_watch:\n", src)
        self.assertIn("github.event_name == 'schedule'", src)
        self.assertIn("cron: '15 9 * * *'", src)
        self.assertIn("timezone: Europe/Madrid", src)
        self.assertIn("actions: read", src)
        self.assertNotIn("actions: write", src)
        self.assertNotIn("issues: write", src)
        self.assertIn("scripts/chronicles_train_schedule_watch.py", src)
        self.assertIn("test_chronicles_train_schedule_watch.py", src)

    @patch.object(watch, "fetch_external_runs", return_value=[])
    def test_main_fails_closed_without_leaking_token(self, _external_mock):
        context = {"GITHUB_REPOSITORY": watch.REPO,
                   "GITHUB_REF": "refs/heads/main",
                   "GITHUB_EVENT_NAME": "schedule",
                   "GH_TOKEN": "test-private-token"}
        with patch.dict(os.environ, context, clear=True):
            with patch.object(watch, "fetch_runs", return_value=[]) as fetch:
                self.assertEqual(watch.main(), 1)
                fetch.assert_called_once_with("test-private-token", observation=unittest.mock.ANY)
                self.assertEqual(fetch.call_args.kwargs["observation"].tzinfo, MADRID)
        with patch.dict(os.environ, {**context, "GITHUB_EVENT_NAME": "push"}, clear=True):
            with patch.object(watch, "fetch_runs") as fetch:
                self.assertEqual(watch.main(), 1)
                fetch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
