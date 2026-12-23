"""Offline source CI workflow identity and verdict tests."""
import io
import json
import pathlib
import sys
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import chronicles_source_ci as ci

SHA = "a" * 40
TOKEN = "test-read-token"


def run(workflow_id, *, state="completed", conclusion="success", **changes):
    name, path = ci.REQUIRED[workflow_id]
    out = {
        "id": workflow_id,
        "workflow_id": workflow_id,
        "name": name,
        "path": path,
        "head_sha": SHA,
        "event": "push",
        "head_branch": "main",
        "repository": {"full_name": ci.SOURCE},
        "status": state,
        "conclusion": conclusion,
    }
    out.update(changes)
    return out


def read(rows):
    return lambda sha, token: {"total_count": len(rows), "workflow_runs": rows}


class VerifyExactSourceCI(unittest.TestCase):
    def setUp(self):
        self.rows = [run(i) for i in ci.REQUIRED]

    def test_authenticated_source_read_is_exact_https_with_redirects_blocked(self):
        payload = {"workflow_runs": self.rows, "total_count": len(self.rows)}
        seen = []
        class Response:
            status = 200
            def __init__(self, req, *, final=None, status=200):
                self.status = status
                self.final = req.full_url if final is None else final
                self.body = io.BytesIO(json.dumps(payload).encode("utf-8"))
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def geturl(self):
                return self.final
            def read(self, amount=-1):
                return self.body.read(amount)

        class Opener:
            def open(self, req, timeout):
                seen.append((req, timeout))
                return Response(req)
        def new_opener(*handlers):
            self.assertEqual(len(handlers), 1)
            blocker = handlers[0]
            self.assertIsInstance(blocker, ci.RejectGithubRedirects)
            dummy = urllib.request.Request(
                "https://api.github.com", headers={"Authorization": "Bearer TOKEN"})
            for code in (301, 302, 303, 307, 308):
                self.assertIsNone(blocker.redirect_request(
                    dummy, None, code, "redirect",
                    {"Location": "https://malicious.invalid/collect"},
                    "https://malicious.invalid/collect"))
            return Opener()

        with patch.object(ci.urllib.request, "build_opener", side_effect=new_opener):
            self.assertEqual(ci.github_runs(SHA, TOKEN), payload)
        self.assertEqual(len(seen), 1)
        request, timeout = seen[0]
        self.assertEqual(timeout, 20)
        self.assertEqual(request.get_header("Authorization"), "Bearer " + TOKEN)
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(
            request.full_url,
            "https://api.github.com/repos/" + ci.SOURCE +
            "/actions/runs?head_sha=" + SHA + "&event=push&per_page=100"
        )

    def test_redirect_or_foreign_success_is_not_accepted_as_source_evidence(self):
        body = json.dumps({"workflow_runs": self.rows, "total_count": 3}).encode()
        class Response:
            status = 200
            def __init__(self, req, final):
                self.final = final
                self.body = io.BytesIO(body)
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def geturl(self):
                return self.final
            def read(self, amount=-1):
                return self.body.read(amount)

        for target in ("https://github.com/login",
                       "https://attacker.invalid/not-the-api",
                       "https://api.github.com/repos/another/repository/actions/runs"):
            with self.subTest(target=target):
                class Opener:
                    def open(self, req, timeout):
                        return Response(req, target)
                with patch.object(ci.urllib.request, "build_opener",
                                  return_value=Opener()):
                    with self.assertRaisesRegex(ci.AdmissionError, "response URL"):
                        ci.github_runs(SHA, TOKEN)

        class RedirectOpener:
            def open(self, req, timeout):
                raise urllib.error.HTTPError(
                    req.full_url, 302, "Moved", {"Location": "https://evil.invalid/"}, None)
        with patch.object(ci.urllib.request, "build_opener",
                          return_value=RedirectOpener()):
            with self.assertRaisesRegex(ci.AdmissionError, "HTTP 302"):
                ci.github_runs(SHA, TOKEN)

    def test_source_ci_reader_rejects_missing_token_or_invalid_sha_before_http(self):
        with patch.object(ci.urllib.request, "build_opener") as opener:
            for sha, token in (("main", TOKEN), (SHA, ""), ("B" * 40, TOKEN)):
                with self.subTest(sha=sha, token=bool(token)):
                    with self.assertRaises(ci.AdmissionError):
                        ci.github_runs(sha, token)
            opener.assert_not_called()

    def test_three_successful_source_main_push_workflows_admit(self):
        self.assertEqual(ci.inspect(SHA, TOKEN, read(self.rows)), "ready")

    def test_missing_or_in_progress_workflow_is_pending(self):
        self.assertEqual(ci.inspect(SHA, TOKEN, read(self.rows[:-1])), "pending")
        rows = list(self.rows)
        rows[1] = run(386812503, state="in_progress", conclusion=None)
        self.assertEqual(ci.inspect(SHA, TOKEN, read(rows)), "pending")

    def test_failure_or_cancellation_blocks_release(self):
        for failure in ("failure", "cancelled", "timed_out", "skipped"):
            with self.subTest(failure=failure):
                rows = list(self.rows)
                rows[0] = run(385763056, conclusion=failure)
                self.assertEqual(ci.inspect(SHA, TOKEN, read(rows)), "blocked")

    def test_source_identity_spoof_and_fork_fail_closed(self):
        for change in (
            {"head_sha": "b" * 40}, {"event": "pull_request"},
            {"head_branch": "develop"}, {"path": ".github/workflows/other.yml"},
            {"repository": {"full_name": "attacker/repo"}}, {"name": "Fake CI"},
        ):
            with self.subTest(change=change):
                rows = list(self.rows)
                rows[1] = run(386812503, **change)
                with self.assertRaises(ci.AdmissionError):
                    ci.inspect(SHA, TOKEN, read(rows))

    def test_newer_failed_run_cannot_be_masked_by_older_success(self):
        rows = list(self.rows) + [run(386812503, id=999999999, conclusion="failure")]
        self.assertEqual(ci.inspect(SHA, TOKEN, read(rows)), "blocked")

    def test_incomplete_or_ambiguous_green_evidence_is_rejected(self):
        for total in (None, True, -1, 2, 4, "3"):
            with self.subTest(total=total), self.assertRaises(ci.AdmissionError):
                ci.inspect(SHA, TOKEN, lambda *_: {"total_count": total, "workflow_runs": self.rows})
        for changes in ({"id": 0}, {"id": True}, {"id": "99"},
                        {"repository": None}, {"workflow_id": []}):
            rows = [dict(self.rows[0], **changes)] + self.rows[1:]
            with self.subTest(changes=changes), self.assertRaises(ci.AdmissionError):
                ci.inspect(SHA, TOKEN, read(rows))
        with self.assertRaises(ci.AdmissionError):
            ci.inspect(SHA, TOKEN, read(self.rows + [dict(self.rows[0], conclusion="failure")]))

    def test_source_ci_body_limit_rejects_valid_json_prefix_with_trailing_bytes(self):
        from unittest.mock import Mock, MagicMock
        body = json.dumps({"total_count": 3, "workflow_runs": self.rows}).encode()
        response = Mock()
        response.status = 200
        response.geturl.return_value = (
            "https://api.github.com/repos/" + ci.SOURCE +
            "/actions/runs?head_sha=" + SHA + "&event=push&per_page=100")
        response.read.side_effect = lambda n: (body.ljust(2_000_000, b" ") + b"X")[:n]
        opener = MagicMock()
        opener.open.return_value.__enter__.return_value = response
        with patch.object(ci.urllib.request, "build_opener", return_value=opener):
            with self.assertRaisesRegex(ci.AdmissionError, "too large"):
                ci.github_runs(SHA, TOKEN)
        response.read.assert_called_once_with(2_000_001)

    def test_bad_sha_or_token_and_truncated_response_rejected(self):
        with self.assertRaises(ci.AdmissionError):
            ci.inspect("main", TOKEN, read(self.rows))
        with self.assertRaises(ci.AdmissionError):
            ci.inspect(SHA, "", read(self.rows))
        with self.assertRaises(ci.AdmissionError):
            ci.inspect(SHA, TOKEN, lambda sha, token: {"total_count": 101, "workflow_runs": self.rows})


class GitHubRetryTests(unittest.TestCase):
    def setUp(self):
        import github_evidence_retry as retry
        self.retry = retry
        self.request = urllib.request.Request("https://api.github.com/repos/example/game/commits/main")

    def error(self, code, headers=None):
        return urllib.error.HTTPError(self.request.full_url, code, "test", headers or {}, None)

    def test_transient_recovery(self):
        from unittest.mock import Mock
        response = object()
        opener = Mock()
        opener.open.side_effect = [self.error(code) for code in (503, 429, 502, 504)] + [response]
        with patch.object(self.retry.time, "sleep") as sleep, patch.object(self.retry.random, "uniform", return_value=0):
            self.assertIs(self.retry.open_github_get(opener, self.request), response)
        self.assertEqual(opener.open.call_count, 5)
        self.assertEqual([x.args[0] for x in sleep.call_args_list], [2, 4, 8, 16])

    def test_exhaustion_and_permanent_errors(self):
        from unittest.mock import Mock
        for code in (503, 401, 403, 404, 422, 302):
            with self.subTest(code=code):
                opener = Mock()
                opener.open.side_effect = [self.error(code) for _ in range(5)]
                with patch.object(self.retry.time, "sleep") as sleep:
                    expected = self.retry.GithubUpstreamUnavailable if code == 503 else urllib.error.HTTPError
                    with self.assertRaises(expected):
                        self.retry.open_github_get(opener, self.request)
                self.assertEqual(opener.open.call_count, 5 if code == 503 else 1)
                self.assertEqual(sleep.call_count, 4 if code == 503 else 0)

    def test_retry_after_is_honored_or_deferred(self):
        from unittest.mock import Mock
        for seconds in (12, 120):
            opener = Mock()
            response = object()
            opener.open.side_effect = [self.error(429, {"Retry-After": str(seconds)}), response]
            with patch.object(self.retry.time, "sleep") as sleep:
                if seconds == 12:
                    self.assertIs(self.retry.open_github_get(opener, self.request), response)
                    sleep.assert_called_once_with(12)
                else:
                    with self.assertRaises(self.retry.GithubUpstreamUnavailable):
                        self.retry.open_github_get(opener, self.request)
                    sleep.assert_not_called()
                    self.assertEqual(opener.open.call_count, 1)

    def test_rejects_mutation_and_wrong_origin_before_network(self):
        from unittest.mock import Mock
        opener = Mock()
        for request in (urllib.request.Request(self.request.full_url, method="POST"),
                        urllib.request.Request("https://attacker.invalid/"),
                        urllib.request.Request("http://api.github.com/")):
            with self.assertRaises(ValueError):
                self.retry.open_github_get(opener, request)
        opener.open.assert_not_called()

    def test_chronicles_exhausted_transport_cannot_admit(self):
        from unittest.mock import Mock
        opener = Mock()
        opener.open.side_effect = [self.error(503) for _ in range(5)]
        with patch.object(ci.urllib.request, "build_opener", return_value=opener), patch.object(self.retry.time, "sleep"):
            with self.assertRaisesRegex(ci.AdmissionError, "GITHUB_UPSTREAM_UNAVAILABLE"):
                ci.github_runs(SHA, TOKEN)


if __name__ == "__main__":
    unittest.main()
