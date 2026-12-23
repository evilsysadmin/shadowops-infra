"""Offline fleet artifact pull and Prometheus freshness contracts."""
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import Mock
import urllib.error
import zipfile

spec = importlib.util.spec_from_file_location("fleet_observation",
    Path(__file__).resolve().parents[1] / "observability/chronicles-deploys/fleet_observation.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def report():
    return {"schema_version": 1, "mode": "read-only", "publish_authorized": False,
            "deployment": "not-verified", "projects": [{"project": "tactical-shadowops",
            "publish_authorized": False, "status": "blocked", "reason": "github-upstream-unavailable",
            "github_transport": {"attempts": 5, "retries": 4, "recovered": 0, "unavailable": 1}}]}


class Response:
    status = 200
    def __init__(self, url, body):
        self.url = url
        self.body = io.BytesIO(body)
    def geturl(self):
        return self.url
    def read(self, size):
        return self.body.read(size)
    def __enter__(self):
        return self
    def __exit__(self, *_):
        return False


class FleetTests(unittest.TestCase):
    def test_report_and_freshness(self):
        samples = mod.report_samples(report())
        self.assertIn('shadowops_fleet_github_retries{project="tactical-shadowops"} 4', samples)
        self.assertIn('reason="github-upstream-unavailable"} 1', samples)
        state = mod.FleetState()
        self.assertTrue(state.poll("token", fetch=lambda *_args, **_kw: ((1, 1), 100, samples)))
        self.assertIn(samples, state.metrics(now=101))
        self.assertNotIn(samples, state.metrics(now=100 + mod.FRESH_SECONDS + 1))
        self.assertIn("shadowops_fleet_observation_fresh 0", state.metrics(now=100 + mod.FRESH_SECONDS + 1))
        self.assertFalse(state.poll("token", fetch=Mock(side_effect=ValueError("private"))))
        self.assertNotIn(samples, state.metrics(now=102))
        self.assertIn("shadowops_fleet_collector_up 0", state.metrics(now=102))

    def test_rejects_bad_report_and_unbounded_labels(self):
        for change in ({"project": 'bad"label'}, {"publish_authorized": True},
                       {"github_transport": {"attempts": True, "retries": 0, "recovered": 0, "unavailable": 0}}):
            payload = report()
            payload["projects"][0].update(change)
            with self.assertRaises(ValueError):
                mod.report_samples(payload)
        payload = report()
        payload["projects"][0]["reason"] = "secret URL"
        self.assertNotIn("secret", mod.report_samples(payload))

    def test_exact_run_attempt_and_no_token_forwarding(self):
        run = {"id": 9, "run_attempt": 2, "head_branch": "main", "event": "push",
               "path": ".github/workflows/" + mod.WORKFLOW, "status": "completed", "conclusion": "failure",
               "repository": {"full_name": mod.REPO}, "head_repository": {"full_name": mod.REPO},
               "updated_at": "2026-12-11T09:00:00Z"}
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("fleet-release-report.json", json.dumps(report()))
        signed = "https://example.blob.core.windows.net/results/file?sig=private"
        calls = []
        def opener(request, timeout):
            calls.append(request)
            url = request.full_url
            if "/workflows/" in url:
                return Response(url, json.dumps({"workflow_runs": [run]}).encode())
            if "/runs/9/artifacts?" in url:
                return Response(url, json.dumps({"artifacts": [
                    {"name": "fleet-release-observation-9-1", "id": 1},
                    {"name": "fleet-release-observation-9-2", "id": 2, "expired": False, "size_in_bytes": 1000}
                ]}).encode())
            if url.endswith("/artifacts/2/zip"):
                raise urllib.error.HTTPError(url, 302, "redirect", {"Location": signed}, None)
            self.assertEqual(url, signed)
            self.assertIsNone(request.get_header("Authorization"))
            return Response(url, buf.getvalue())
        result = mod.fetch_snapshot("synthetic", opener=opener)
        self.assertEqual(result[0], (9, 2))
        self.assertEqual(len(calls), 4)
        self.assertTrue(all(req.get_header("Authorization") == "Bearer synthetic" for req in calls[:3]))
        self.assertEqual(mod.fetch_snapshot("synthetic", cached=result, opener=opener), result)
        self.assertEqual(len(calls), 5)

    def test_scheduled_observation_requires_same_trusted_main_identity(self):
        run = {"id": 9, "run_attempt": 1, "head_branch": "main", "event": "schedule",
               "path": ".github/workflows/" + mod.WORKFLOW, "status": "completed",
               "repository": {"full_name": mod.REPO}, "head_repository": {"full_name": mod.REPO}}
        self.assertTrue(mod.trusted_run(run))
        for change in ({"head_branch": "topic"}, {"event": "pull_request"},
                       {"path": ".github/workflows/other.yml"},
                       {"head_repository": {"full_name": "other/repo"}},
                       {"status": "in_progress"}):
            self.assertFalse(mod.trusted_run({**run, **change}))

    def test_redirect_allowlist_and_trusted_main(self):
        for url in ("http://example.blob.core.windows.net/x", "https://evil.invalid/x",
                    "https://example.blob.core.windows.net.evil.invalid/x",
                    "https://user@example.blob.core.windows.net/x"):
            with self.assertRaises(ValueError):
                mod.signed_storage(url)
        self.assertFalse(mod.trusted_run({"head_branch": "topic"}))


if __name__ == "__main__":
    unittest.main()
