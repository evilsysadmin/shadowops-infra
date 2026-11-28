"""Production never promotes a SHA without two exact trusted staging receipts."""
from pathlib import Path
import sys
import unittest
from io import BytesIO
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import chronicles_production_admission as promotion

SHA = "a" * 40
TOKEN = "read-only-token"


def fake_get(*, missing=None, corrupt=None, ancestor=True):
    calls = []
    def get(path, token):
        assert token == TOKEN
        calls.append(path)
        if "/compare/" in path:
            return {"status": "ahead" if ancestor else "diverged"}
        if "/actions/artifacts?" in path:
            kind = "api" if "chronicles-api-staging-" in path else "pages"
            return {"total_count": 0 if kind == missing else 1,
                    "artifacts": [] if kind == missing else [{
                        "name": promotion.RECEIPTS[kind][1] + SHA,
                        "expired": False,
                        "workflow_run": {"id": 1 if kind == "api" else 2, "head_branch": "main"},
                    }]}
        if "/actions/runs/" in path:
            kind = "api" if path.endswith("/1") else "pages"
            row = {"id": 1 if kind == "api" else 2, "status": "completed",
                   "conclusion": "success", "path": promotion.RECEIPTS[kind][0],
                   "head_branch": "main", "repository": {"full_name": promotion.INFRA},
                   "event": "workflow_dispatch"}
            if kind == corrupt:
                row["conclusion"] = "failure"
            return row
        raise AssertionError(path)
    return get, calls


class PromotionGateTests(unittest.TestCase):
    def test_real_github_compare_route_is_safe_but_traversal_is_not(self):
        path = f"repos/{promotion.SOURCE}/compare/{SHA}...main"
        with patch.object(promotion.urllib.request, "build_opener") as builder:
            request = builder.return_value.open
            response = BytesIO(b'{"status":"ahead"}')
            response.status = 200
            response.geturl = lambda: "https://api.github.com/" + path
            request.return_value.__enter__.return_value = response
            self.assertEqual(promotion.github_read(path, TOKEN), {"status": "ahead"})
            self.assertEqual(request.call_args.args[0].full_url, "https://api.github.com/" + path)
            self.assertIsInstance(builder.call_args.args[0], promotion.RejectGithubRedirects)
        for bad in ("repos/owner/repo/../secrets", "repos/owner/repo/./secrets"):
            with self.subTest(bad=bad):
                with patch.object(promotion.urllib.request, "build_opener") as request:
                    with self.assertRaisesRegex(promotion.PromotionError, "Unsafe evidence path"):
                        promotion.github_read(bad, TOKEN)
                    request.assert_not_called()

    def test_github_evidence_rejects_redirects_and_foreign_response(self):
        path = f"repos/{promotion.SOURCE}/compare/{SHA}...main"
        with patch.object(promotion.urllib.request, "build_opener") as builder:
            request = builder.return_value.open
            response = BytesIO(b'{"status":"ahead"}')
            response.status = 200
            response.geturl = lambda: "https://foreign.invalid/evidence"
            request.return_value.__enter__.return_value = response
            with self.assertRaisesRegex(promotion.PromotionError, "origin or status"):
                promotion.github_read(path, TOKEN)
            handler = builder.call_args.args[0]
            original = request.call_args.args[0]
            self.assertEqual(original.get_header("Authorization"), "Bearer " + TOKEN)
            for code in (301, 302, 303, 307, 308):
                self.assertIsNone(handler.redirect_request(
                    original, None, code, "", {}, "https://foreign.invalid"))
            request.side_effect = promotion.urllib.error.HTTPError(
                original.full_url, 302, "private-provider-response", {}, None)
            with self.assertRaises(promotion.PromotionError) as raised:
                promotion.github_read(path, TOKEN)
            self.assertNotIn("private-provider-response", str(raised.exception))
            self.assertEqual(promotion.evidence_reason(raised.exception), ("http-302", False))

    def test_admits_only_two_successful_receipts_and_green_source(self):
        get, calls = fake_get()
        promotion.admit(SHA, TOKEN, read=get, source_ci=lambda *_: "ready")
        self.assertEqual(sum("/actions/artifacts?" in p for p in calls), 2)
        for kind in ("api", "pages"):
            with self.subTest(kind=kind):
                get, _ = fake_get(missing=kind)
                with self.assertRaisesRegex(promotion.PromotionError, "Missing successful"):
                    promotion.admit(SHA, TOKEN, read=get, source_ci=lambda *_: "ready")
                get, _ = fake_get(corrupt=kind)
                with self.assertRaisesRegex(promotion.PromotionError, "Missing successful"):
                    promotion.admit(SHA, TOKEN, read=get, source_ci=lambda *_: "ready")

    def test_older_main_commit_allowed_but_unmerged_sha_rejected(self):
        get, _ = fake_get()
        promotion.admit(SHA, TOKEN, read=get, source_ci=lambda *_: "ready")
        get, _ = fake_get(ancestor=False)
        with self.assertRaisesRegex(promotion.PromotionError, "protected main"):
            promotion.admit(SHA, TOKEN, read=get, source_ci=lambda *_: "ready")

    def test_refuses_missing_sha_token_and_failed_source_ci(self):
        get, _ = fake_get()
        for sha, token in (("", TOKEN), ("b" * 39, TOKEN), (SHA, "")):
            with self.subTest(sha=sha):
                with self.assertRaises(promotion.PromotionError):
                    promotion.admit(sha, token, read=get, source_ci=lambda *_: "ready")
        with self.assertRaisesRegex(promotion.PromotionError, "required CI"):
            promotion.admit(SHA, TOKEN, read=get, source_ci=lambda *_: "blocked")

    def test_rejects_untrusted_run_identity_and_artifact_status(self):
        for kind in ("api", "pages"):
            get, _ = fake_get()
            def untrusted(path, token):
                data = get(path, token)
                if "/actions/runs/" in path:
                    data["repository"]["full_name"] = promotion.SOURCE
                return data
            self.assertFalse(promotion.verified_receipt(SHA, kind, TOKEN, untrusted))
            def expired(path, token):
                data = get(path, token)
                if "/actions/artifacts?" in path:
                    for item in data["artifacts"]:
                        item["expired"] = True
                return data
            self.assertFalse(promotion.verified_receipt(SHA, kind, TOKEN, expired))

    def test_production_api_receipt_trusted_and_independent(self):
        def read(path, token):
            self.assertEqual(token, TOKEN)
            if "/actions/artifacts?" in path:
                return {"total_count": 1, "artifacts": [{
                    "name": "chronicles-api-production-" + SHA, "expired": False,
                    "workflow_run": {"id": 90, "head_branch": "main"}}]}
            return {"id": 90, "path": promotion.RECEIPTS["production-api"][0],
                    "status": "completed", "conclusion": "success",
                    "head_branch": "main", "event": "workflow_dispatch",
                    "repository": {"full_name": promotion.INFRA}}
        self.assertTrue(promotion.verified_receipt(SHA, "production-api", TOKEN, read))
        def bogus(path, token):
            value = read(path, token)
            if "/actions/runs/" in path:
                value["event"] = "push"
            return value
        self.assertFalse(promotion.verified_receipt(SHA, "production-api", TOKEN, bogus))
        get, calls = fake_get()
        promotion.admit(SHA, TOKEN, read=get, source_ci=lambda *_: "ready")
        self.assertFalse(any("chronicles-api-production-" in path for path in calls))


    def test_old_receipt_cannot_approve_a_different_child_run(self):
        def get(path, token):
            self.assertEqual(token, TOKEN)
            if "/actions/artifacts?" in path:
                return {"total_count": 2, "artifacts": [
                    {"name": "chronicles-api-production-" + SHA,
                     "expired": False,
                     "workflow_run": {"id": 91, "head_branch": "main"}},
                    {"name": "chronicles-api-production-" + SHA,
                     "expired": False,
                     "workflow_run": {"id": 90, "head_branch": "main"}},
                ]}
            run_id = int(path.rsplit("/", 1)[-1])
            return {"id": run_id, "path": promotion.RECEIPTS["production-api"][0],
                    "status": "completed",
                    "conclusion": "success" if run_id == 90 else "failure",
                    "head_branch": "main", "event": "workflow_dispatch",
                    "repository": {"full_name": promotion.INFRA}}

        # Without a correlated run ID, historical healthy receipts remain
        # useful for read-only audits and already deployed same-SHA checks.
        self.assertTrue(promotion.verified_receipt(SHA, "production-api", TOKEN, get))
        self.assertTrue(promotion.verified_receipt(
            SHA, "production-api", TOKEN, get, expected_run_id=90))
        self.assertFalse(promotion.verified_receipt(
            SHA, "production-api", TOKEN, get, expected_run_id=91))
        self.assertFalse(promotion.verified_receipt(
            SHA, "production-api", TOKEN, get, expected_run_id=92))
        for invalid in (True, "90", -2, 0):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(promotion.PromotionError, "expected receipt"):
                    promotion.verified_receipt(
                        SHA, "production-api", TOKEN, get, expected_run_id=invalid)

    def test_production_pages_receipt_requires_main_workflow_dispatch(self):
        def get(path, token):
            self.assertEqual(token, TOKEN)
            if "/actions/artifacts?" in path:
                return {"total_count": 1, "artifacts": [{
                    "name": "chronicles-pages-production-" + SHA,
                    "expired": False,
                    "workflow_run": {"id": 99, "head_branch": "main"},
                }]}
            return {"id": 99, "path": promotion.RECEIPTS["production-pages"][0],
                    "status": "completed", "conclusion": "success",
                    "head_branch": "main", "event": "workflow_dispatch",
                    "repository": {"full_name": promotion.INFRA}}
        self.assertTrue(promotion.verified_receipt(SHA, "production-pages", TOKEN, get))
        def invalid(path, token):
            response = get(path, token)
            if "/actions/runs/" in path:
                response["event"] = "push"
            return response
        self.assertFalse(promotion.verified_receipt(SHA, "production-pages", TOKEN, invalid))


if __name__ == "__main__":
    unittest.main()
