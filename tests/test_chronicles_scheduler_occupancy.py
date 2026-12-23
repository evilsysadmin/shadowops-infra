"""Cloudflare Worker first-install guard: mock responses only, no network."""
from pathlib import Path
import io
import json
import os
import sys
import unittest
import urllib.error
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import chronicles_scheduler_occupancy as guard

ACCOUNT = "a" * 32
TOKEN = "sensitive-token"


class Response:
    def __init__(self, url):
        self.url = url

    def geturl(self):
        return self.url

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class WorkerOccupancyTests(unittest.TestCase):
    def url(self):
        return f"{guard.API_ROOT}/{ACCOUNT}/workers/scripts/{guard.SCRIPT_NAME}"

    def test_exact_authenticated_404_allows_first_install(self):
        calls = []
        def opener(req, timeout):
            calls.append((req, timeout))
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)
        guard.assert_worker_absent(ACCOUNT, TOKEN, opener=opener)
        request, timeout = calls[0]
        self.assertEqual(timeout, 15)
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(request.full_url, self.url())
        self.assertEqual(request.get_header("Authorization"), f"Bearer {TOKEN}")
        self.assertNotIn("Cookie", request.headers)

    def test_existing_worker_is_never_overwritten(self):
        with self.assertRaisesRegex(guard.OccupancyError, "already exists"):
            guard.assert_worker_absent(
                ACCOUNT, TOKEN, opener=lambda req, timeout: Response(req.full_url))

    def test_non404_or_redirected_404_fails_closed(self):
        for status in (400, 401, 403, 408, 409, 429, 500, 503):
            with self.subTest(status=status), self.assertRaises(guard.OccupancyError):
                guard.assert_worker_absent(
                    ACCOUNT, TOKEN,
                    opener=lambda req, timeout: (_ for _ in ()).throw(
                        urllib.error.HTTPError(req.full_url, status, "provider", {}, None)))
        with self.assertRaisesRegex(guard.OccupancyError, "cannot be verified"):
            guard.assert_worker_absent(
                ACCOUNT, TOKEN,
                opener=lambda req, timeout: (_ for _ in ()).throw(
                    urllib.error.HTTPError(
                        "https://untrusted.example/worker", 404, "Not Found", {}, None)))
        with self.assertRaisesRegex(guard.OccupancyError, "response origin"):
            guard.assert_worker_absent(
                ACCOUNT, TOKEN,
                opener=lambda req, timeout: Response("https://untrusted.example/worker"))

    def test_http_diagnostics_are_actionable_and_redacted(self):
        env = {"CLOUDFLARE_ACCOUNT_ID": ACCOUNT, "CLOUDFLARE_API_TOKEN": TOKEN}
        for status, reason in ((400, "bad-request"), (401, "authentication-or-scope"),
                               (403, "authentication-or-scope"), (429, "rate-limited"),
                               (503, "provider-unavailable"), (302, "redirect-rejected")):
            for operation, target in ((["--inspect"], "worker_occupancy"),
                                      (["--inspect-deployment"], "active_deployment")):
                with self.subTest(status=status, operation=operation):
                    secret_body = io.BytesIO(("provider body " + TOKEN).encode())
                    err = urllib.error.HTTPError(self.url(), status,
                                                 TOKEN, {}, secret_body)
                    if target == "worker_occupancy":
                        with self.assertRaises(guard.OccupancyError) as raised:
                            guard.worker_occupancy(ACCOUNT, TOKEN,
                                opener=lambda *_args, **_kwargs: (_ for _ in ()).throw(err))
                        failure = raised.exception
                    else:
                        failure = err
                    with patch.dict(os.environ, env), \
                            patch.object(guard, target, side_effect=failure), \
                            patch("sys.stderr", new_callable=io.StringIO) as output:
                        self.assertEqual(guard.main(operation), 1)
                    self.assertIn(f"http_status={status} reason={reason}", output.getvalue())
                    self.assertNotIn(TOKEN, output.getvalue())
                    self.assertNotIn(ACCOUNT, output.getvalue())
                    self.assertEqual(secret_body.tell(), 0)

    def test_bad_id_or_absent_token_never_calls_provider(self):
        def forbidden(*_args, **_kwargs):
            raise AssertionError("should not call API")
        for value in ("", "not-an-id", "A" * 32, ACCOUNT + "/other", ACCOUNT + "\\n"):
            with self.subTest(value=value), self.assertRaises(guard.OccupancyError):
                guard.assert_worker_absent(value, TOKEN, opener=forbidden)
        for token in ("", " ", None):
            with self.subTest(token=token), self.assertRaises(guard.OccupancyError):
                guard.assert_worker_absent(ACCOUNT, token, opener=forbidden)

    def test_inspection_reports_present_or_absent_without_authorizing_install(self):
        env = {"CLOUDFLARE_ACCOUNT_ID": ACCOUNT, "CLOUDFLARE_API_TOKEN": TOKEN}
        for state in ("present", "absent"):
            with self.subTest(state=state), patch.dict(os.environ, env), \
                    patch.object(guard, "worker_occupancy", return_value=state) as lookup, \
                    patch.object(guard, "assert_worker_absent") as install, \
                    patch("sys.stdout", new_callable=io.StringIO) as output:
                self.assertEqual(guard.main(["--inspect"]), 0)
                self.assertEqual(output.getvalue().strip(),
                                 "CHRONICLES_SCHEDULER_NAME_" + state.upper())
                lookup.assert_called_once_with(ACCOUNT, TOKEN)
                install.assert_not_called()

    def test_production_transport_does_not_forward_authorization_on_redirect(self):
        handler = guard.RejectRedirects()
        req = guard.urllib.request.Request(self.url(),
                                          headers={"Authorization": "Bearer " + TOKEN})
        for code in (301, 302, 303, 307, 308):
            self.assertIsNone(handler.redirect_request(
                req, None, code, "", {}, "https://foreign.invalid"))
        with patch.object(guard.urllib.request, "build_opener") as builder:
            guard.open_no_redirect(req, timeout=15)
            self.assertIsInstance(builder.call_args.args[0], guard.RejectRedirects)
            builder.return_value.open.assert_called_once_with(req, timeout=15)

    def test_active_deployment_requires_exact_origin_single_version_and_valid_ids(self):
        deployment = "182bd5e5-6e1a-4fe4-a799-aa6d9a6ab26e"
        version = "023e105f-2a42-4f8b-a1c1-73f6a2a30c0f"
        row = {"id": deployment, "strategy": "percentage",
               "versions": [{"version_id": version, "percentage": 100}]}
        url = self.url() + "/deployments"
        def response(data, origin=url):
            result = Response(origin)
            result.status = 200
            result.read = lambda n: json.dumps(data).encode()[:n]
            return result
        def payload(rows):
            return {"success": True, "result": {"deployments": rows}}
        def opener(req, timeout):
            self.assertEqual((req.full_url, req.get_method(), timeout), (url, "GET", 15))
            return response(payload([row]))
        self.assertEqual(guard.active_deployment(ACCOUNT, TOKEN, opener=opener),
                         (deployment, version))
        for invalid in (payload([]), payload([{**row, "id": "invalid"}]),
                        payload([{**row, "versions": row["versions"] * 2}]),
                        payload([{**row, "versions": [{"version_id": version, "percentage": 50}]}]),
                        {"success": False}, {}):
            with self.subTest(invalid=invalid), self.assertRaises(guard.OccupancyError):
                guard.active_deployment(ACCOUNT, TOKEN,
                    opener=lambda *_args, **_kwargs: response(invalid))
        with self.assertRaises(guard.OccupancyError):
            guard.active_deployment(ACCOUNT, TOKEN,
                opener=lambda *_args, **_kwargs: response(payload([row]), "https://foreign.invalid"))
        with patch.object(guard, "active_deployment", return_value=(deployment, version)) as read:
            self.assertEqual(guard.require_deployment(ACCOUNT, TOKEN, deployment), (deployment, version))
            with self.assertRaisesRegex(guard.OccupancyError, "changed"):
                guard.require_deployment(ACCOUNT, TOKEN, version)
            with self.assertRaisesRegex(guard.OccupancyError, "required"):
                guard.require_deployment(ACCOUNT, TOKEN, "")
            self.assertEqual(read.call_count, 2)

    def test_canary_requires_exact_secret_binding_metadata(self):
        url = self.url() + "/secrets/GH_ACTIONS_TOKEN"
        good = {"success": True, "result": {"name": "GH_ACTIONS_TOKEN", "type": "secret_text"}}
        def reply(data, origin=url):
            result = Response(origin)
            result.status = 200
            result.read = lambda n: json.dumps(data).encode()[:n]
            return result
        def opener(req, timeout):
            self.assertEqual((req.full_url, req.get_method(), timeout), (url, "GET", 15))
            return reply(good)
        guard.require_canary_secret(ACCOUNT, TOKEN, opener=opener)
        for data in ({"success": False}, {"success": True, "result": {}},
                     {"success": True, "result": {"name": "other", "type": "secret_text"}},
                     {"success": True, "result": {"name": "GH_ACTIONS_TOKEN", "type": "plain_text"}}):
            with self.subTest(data=data), self.assertRaises(guard.OccupancyError):
                guard.require_canary_secret(ACCOUNT, TOKEN,
                    opener=lambda *_args, **_kwargs: reply(data))
        with self.assertRaises(guard.OccupancyError):
            guard.require_canary_secret(ACCOUNT, TOKEN,
                opener=lambda *_args, **_kwargs: reply(good, "https://foreign.invalid"))

    def test_postdeploy_mode_requires_exact_bindings_and_stable_deployment(self):
        from unittest.mock import Mock
        identity = ("182bd5e5-6e1a-4fe4-a799-aa6d9a6ab26e", "023e105f-2a42-4f8b-a1c1-73f6a2a30c0f")
        url = self.url() + "/settings"
        def row(name, text):
            return {"name": name, "type": "plain_text", "text": text}
        disabled = [row("SCHEDULER_ENABLED", "false"), row("SCHEDULER_DRY_RUN", "true")]
        canary = [row("SCHEDULER_ENABLED", "true"), row("SCHEDULER_DRY_RUN", "true"),
                  {"name": "GH_ACTIONS_TOKEN", "type": "secret_text"}]
        def opener_for(bindings, origin=url):
            def open_settings(req, timeout):
                self.assertEqual((req.full_url, req.get_method(), timeout), (url, "GET", 15))
                result = Response(origin)
                result.status = 200
                result.read = lambda n: json.dumps({"success": True, "result": {
                    "bindings": bindings}}).encode()[:n]
                return result
            return open_settings
        for mode, bindings in (("disabled", disabled), ("canary", canary)):
            deployment = Mock(return_value=identity)
            self.assertEqual(guard.verify_mode(ACCOUNT, TOKEN, mode,
                opener=opener_for(bindings), deployment=deployment), identity)
            self.assertEqual(deployment.call_count, 2)
        for mode, bindings in (("disabled", canary), ("canary", disabled),
                               ("canary", canary[:-1]),
                               ("canary", canary + [canary[0]]),
                               ("disabled", [disabled[0], row("SCHEDULER_DRY_RUN", "false")])):
            with self.subTest(mode=mode, bindings=bindings), self.assertRaises(guard.OccupancyError):
                guard.verify_mode(ACCOUNT, TOKEN, mode,
                    opener=opener_for(bindings), deployment=Mock(return_value=identity))
        with self.assertRaisesRegex(guard.OccupancyError, "changed"):
            guard.verify_mode(ACCOUNT, TOKEN, "canary", opener=opener_for(canary),
                deployment=Mock(side_effect=[identity, identity[::-1]]))
        with self.assertRaises(guard.OccupancyError):
            guard.verify_mode(ACCOUNT, TOKEN, "disabled",
                opener=opener_for(disabled, "https://foreign.invalid"),
                deployment=Mock(return_value=identity))

    def test_main_only_logs_safe_error_without_provider_body_or_token(self):
        env = {"CLOUDFLARE_ACCOUNT_ID": ACCOUNT, "CLOUDFLARE_API_TOKEN": TOKEN}
        with patch.dict(os.environ, env), patch.object(
            guard, "assert_worker_absent",
            side_effect=urllib.error.URLError("secret response: " + TOKEN),
        ):
            with patch("sys.stderr", new_callable=io.StringIO) as output:
                self.assertEqual(guard.main([]), 1)
            self.assertIn("CHRONICLES_SCHEDULER_OCCUPANCY_BLOCKED", output.getvalue())
            self.assertNotIn(TOKEN, output.getvalue())


if __name__ == "__main__":
    unittest.main()
