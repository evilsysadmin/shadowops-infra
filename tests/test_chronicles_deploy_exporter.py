"""Offline, deterministic tests for private GitHub Actions Prometheus exporter."""
import importlib.util
from datetime import datetime
from pathlib import Path
import sys
import unittest
import urllib.error

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "observability/chronicles-deploys/exporter.py"
spec = importlib.util.spec_from_file_location("chronicles_deploy_exporter", PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def run(run_id, title, event, created, conclusion="success",
        status="completed", duration=60):
    return {
        "id": run_id, "display_title": title, "event": event,
        "head_branch": "main", "path": ".github/workflows/" + mod.WORKFLOWS["train"],
        "repository": {"full_name": mod.REPO},
        "created_at": f"2026-11-23T08:{created:02d}:00Z",
        "run_started_at": f"2026-11-23T08:{created:02d}:00Z",
        "updated_at": f"2026-11-23T08:{created + duration // 60:02d}:00Z",
        "status": status, "conclusion": conclusion,
    }


class ExporterTests(unittest.TestCase):
    def test_no_false_production_classification_for_pages_manual_dispatch(self):
        self.assertEqual(mod.environment("pages", run(1, "ShadowOps Pages",
                                                     "workflow_dispatch", 1)),
                         "unspecified")
        self.assertEqual(mod.environment("pages", run(1, "ShadowOps Pages",
                                                     "push", 1)), "staging")
        self.assertIsNone(mod.environment("pages", run(1, "CI",
                                                      "pull_request", 1)))
        self.assertEqual(mod.environment("train", run(1, "train", "schedule", 1)),
                         "production")
        self.assertIsNone(mod.environment("train", run(
            2, "Chronicles train · 08:00 Madrid · dry-run",
            "workflow_dispatch", 2)))
        self.assertEqual(mod.environment("api", run(1, "Chronicles API · PRODUCTION",
                                                   "workflow_dispatch", 1)),
                         "production")
        self.assertIsNone(mod.environment("api", run(1, "undetermined",
                                                    "workflow_dispatch", 1)))

    def test_last_completed_success_running_and_duration(self):
        data = {
            "train": {"workflow_runs": [
                run(5, "train", "schedule", 12, status="in_progress",
                    conclusion=None),
                run(4, "train", "schedule", 10, conclusion="failure"),
                run(3, "train", "schedule", 6, conclusion="success"),
            ]},
            "api": {"workflow_runs": [
                run(7, "Chronicles API · PRODUCTION", "workflow_dispatch", 11),
                run(8, "Chronicles API · STAGING", "push", 9),
            ]},
            "pages": {"workflow_runs": [
                run(9, "Pages", "workflow_dispatch", 8),
            ]},
        }
        result = mod.render_runs(data)
        self.assertIn('shadowops_deploy_running{component="train",environment="production"} 1', result)
        self.assertIn('shadowops_deploy_last_run_id{component="train",environment="production"} 5', result)
        self.assertIn('shadowops_deploy_last_completed_success{component="train",environment="production"} 0', result)
        self.assertIn('shadowops_deploy_last_result{component="train",environment="production",result="failure"} 1', result)
        self.assertIn('shadowops_deploy_last_completed_duration_seconds{component="train",environment="production"} 60', result)
        self.assertIn('shadowops_deploy_last_success_timestamp_seconds{component="train",environment="production"} ', result)
        self.assertNotIn('shadowops_deploy_last_result{component="train",environment="production",result="success"}', result)
        self.assertIn('shadowops_deploy_last_run_id{component="pages",environment="unspecified"} 9', result)

    def test_canary_success_cannot_hide_failed_production_train(self):
        data = {name: {"workflow_runs": []} for name in mod.WORKFLOWS}
        title = "Chronicles train · 08:00 Madrid · external-canary"
        for conclusion in ("success", "failure"):
            with self.subTest(conclusion=conclusion):
                data["train"]["workflow_runs"] = [
                    run(10, title, "workflow_dispatch", 12, conclusion=conclusion),
                    run(9, "Chronicles train · 08:00 Madrid · dry-run",
                        "workflow_dispatch", 11),
                    run(8, "Chronicles train · 08:00 Madrid · external-schedule",
                        "workflow_dispatch", 10, conclusion="failure"),
                    run(7, "train", "schedule", 6),
                ]
                result = mod.render_runs(data)
                self.assertIn('shadowops_deploy_last_run_id{component="train",environment="production"} 8', result)
                self.assertIn('shadowops_deploy_last_completed_success{component="train",environment="production"} 0', result)
                self.assertIn('shadowops_deploy_last_run_id{component="train",environment="canary"} 10', result)
                self.assertIn('shadowops_deploy_last_completed_success{component="train",environment="canary"} ' +
                              str(int(conclusion == "success")), result)
                self.assertNotIn('shadowops_deploy_last_run_id{component="train",environment="production"} 10', result)
        self.assertIsNone(mod.environment("train", run(11, title, "schedule", 13)))

    def test_no_duplicate_time_series_on_newer_failed_run(self):
        data = {name: {"workflow_runs": []} for name in mod.WORKFLOWS}
        data["train"]["workflow_runs"] = [
            run(9, "train", "schedule", 11, conclusion="failure"),
            run(8, "train", "schedule", 10, conclusion="success"),
        ]
        result = mod.render_runs(data)
        self.assertEqual(result.count("shadowops_deploy_last_completed_success{"), 1)
        self.assertEqual(result.count("shadowops_deploy_last_success_timestamp_seconds{"), 1)

    def test_train_metrics_require_protected_main_workflow_identity(self):
        good = run(9, "train", "schedule", 1)
        self.assertEqual(mod.environment("train", good), "production")
        for change in ({"head_branch": "topic"}, {"path": ".github/workflows/other.yml"},
                       {"repository": {"full_name": "fork/repo"}}, {"repository": None},
                       {"id": True}, {"id": 0}):
            row = {**good, **change, "created_at": "2026-11-29T07:00:00Z"}
            with self.subTest(change=change):
                self.assertIsNone(mod.environment("train", row))
                self.assertNotEqual(mod.daily_trigger_on_time(
                    {"total_count": 1, "workflow_runs": [row]},
                    datetime.fromisoformat("2026-11-29T10:00:00+00:00").timestamp()), 1)

    def test_daily_punctuality_is_dst_aware_and_never_counts_canary_or_manual(self):
        for day, timely, late in (
            ("2026-07-15", "06:00", "06:16"),
            ("2026-11-29", "07:00", "07:16"),
        ):
            def stamp(hm):
                return day + "T" + hm + ":00Z"
            def record(hm, event="schedule", title="train"):
                return {**run(12, title, event, 1), "head_branch": "main",
                        "created_at": stamp(hm)}
            now = datetime.fromisoformat(day + "T10:00:00+00:00").timestamp()
            self.assertEqual(mod.daily_trigger_on_time(
                {"total_count": 1, "workflow_runs": [record(timely)]}, now), 1)
            self.assertEqual(mod.daily_trigger_on_time(
                {"total_count": 1, "workflow_runs": [record(timely, "workflow_dispatch",
                   "Chronicles train · 08:00 Madrid · external-schedule")]}, now), 1)
            for row in (record(late), record(timely, "workflow_dispatch",
                        "Chronicles train · 08:00 Madrid · external-canary"),
                        record(timely, "workflow_dispatch", "manual")):
                self.assertEqual(mod.daily_trigger_on_time(
                    {"total_count": 1, "workflow_runs": [row]}, now), 0)
            self.assertIsNone(mod.daily_trigger_on_time(
                {"total_count": 101, "workflow_runs": [record(late)]}, now))
            self.assertIsNone(mod.daily_trigger_on_time(
                {"total_count": 0, "workflow_runs": []},
                datetime.fromisoformat(stamp(timely)).timestamp()))
        data = {kind: {"total_count": 0, "workflow_runs": []} for kind in mod.WORKFLOWS}
        self.assertIn('shadowops_deploy_daily_trigger_on_time{component="train",environment="production"} 0',
                      mod.render_runs(data, now=now))

    def test_unavailable_api_exposes_failure_and_preserves_previous_metrics(self):
        state = mod.State()
        payloads = {kind: {"workflow_runs": []} for kind in mod.WORKFLOWS}
        payloads["train"]["workflow_runs"] = [run(5, "train", "schedule", 2)]
        self.assertTrue(state.poll(fetch=lambda k, token: payloads[k], now=lambda: 100))
        self.assertIn("shadowops_exporter_up 1", state.metrics())
        def broken(*_):
            raise urllib.error.HTTPError("https://api.github.com/", 403,
                                         "forbidden", None, None)
        self.assertFalse(state.poll(fetch=broken, now=lambda: 200))
        self.assertIn("shadowops_exporter_up 0", state.metrics())
        self.assertIn("shadowops_exporter_last_success_timestamp_seconds 100", state.metrics())
        self.assertIn('shadowops_deploy_last_run_id{component="train",environment="production"} 5',
                      state.metrics())

    def test_authenticated_exporter_rejects_redirects_and_foreign_evidence(self):
        from unittest.mock import Mock, patch
        import json
        import urllib.request
        url = mod.GITHUB + mod.WORKFLOWS["train"] + "/runs?per_page=100&branch=main"
        class Response:
            status = 200
            def __init__(self, origin):
                self.origin = origin
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def geturl(self):
                return self.origin
            def read(self, size):
                return json.dumps({"workflow_runs": []}).encode()[:size]
        opener = Mock(return_value=Response(url))
        self.assertEqual(mod.fetch_workflow("train", "private", opener=opener),
                         {"workflow_runs": []})
        req = opener.call_args.args[0]
        self.assertEqual(req.full_url, url)
        self.assertEqual(req.get_header("Authorization"), "Bearer private")
        self.assertEqual(req.get_method(), "GET")
        with self.assertRaises(RuntimeError):
            mod.fetch_workflow("train", "private",
                               opener=Mock(return_value=Response("https://foreign.invalid")))
        with patch.object(mod.urllib.request, "build_opener") as builder:
            mod.open_no_redirect(req, timeout=15)
            handler = builder.call_args.args[0]
            for code in (301, 302, 303, 307, 308):
                self.assertIsNone(handler.redirect_request(req, None, code, "", {},
                    "https://foreign.invalid"))
            builder.return_value.open.assert_called_once_with(req, timeout=15)

    def test_telemetry_alert_detects_a_frozen_poller(self):
        rules = (PATH.parent / "alerts.yml").read_text()
        self.assertIn("time() - shadowops_exporter_last_poll_timestamp_seconds", rules)
        self.assertIn("> 900", rules)

    def test_malformed_data_is_fail_closed(self):
        state = mod.State()
        self.assertFalse(state.poll(fetch=lambda *_: {"workflow_runs": None},
                                    now=lambda: 10))
        self.assertIn("shadowops_exporter_up 0", state.metrics())
        self.assertIsNone(mod.timestamp("invalid date"))
        self.assertIsNone(mod.timestamp(None))
        self.assertIsNone(mod.environment("other", {"event": "push"}))

    def test_dashboard_has_separate_fresh_instant_slo_and_canary_panels(self):
        import json
        dash = json.loads((PATH.parent / "dashboard.json").read_text())
        panels = {p["id"]: p for p in dash["panels"]}
        self.assertEqual(len(panels), len(dash["panels"]))
        for panel_id, metric, env in (
            (7, "shadowops_deploy_daily_trigger_on_time", "production"),
            (8, "shadowops_deploy_last_completed_success", "canary"),
        ):
            target = panels[panel_id]["targets"][0]
            self.assertIs(target["instant"], True)
            self.assertIn(metric, target["expr"])
            self.assertIn('environment="' + env + '"', target["expr"])
            self.assertIn("shadowops_exporter_up == 1", target["expr"])
            self.assertIn("shadowops_exporter_last_success_timestamp_seconds < 900", target["expr"])
            self.assertTrue(panels[panel_id]["fieldConfig"]["defaults"]["noValue"])
        for i, left in enumerate(dash["panels"]):
            a = left["gridPos"]
            for right in dash["panels"][i + 1:]:
                b = right["gridPos"]
                self.assertTrue(a["x"] + a["w"] <= b["x"] or
                                b["x"] + b["w"] <= a["x"] or
                                a["y"] + a["h"] <= b["y"] or
                                b["y"] + b["h"] <= a["y"])

    def test_query_paths_are_fixed_and_credentials_not_exported(self):
        self.assertEqual(len(mod.WORKFLOWS), 3)
        self.assertTrue(all(".." not in path for path in mod.WORKFLOWS.values()))
        self.assertNotIn("Bearer", mod.State().metrics())
        self.assertNotIn("Authorization", mod.State().metrics())


if __name__ == "__main__":
    unittest.main()
