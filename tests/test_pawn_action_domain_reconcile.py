"""Offline tests for locked-only domain reconciliation."""
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pawn_action_domain_reconcile as target


class Reader:
    account = "a" * 32

    def __init__(self):
        self.domain = "absent"
        self.dns = "absent"
        self.deployment = {"id": "first", "environment": "production",
                           "url": "https://" + target.FIRST_ALIAS,
                           "deployment_trigger": {"metadata": {"commit_hash": target.FIRST_SHA}}}

    def state(self):
        return {"pages": "owned", "dns": self.dns, "custom_domain": self.domain}

    def get(self, path):
        if path.startswith("/zones?"):
            return 200, [{"name": target.ZONE, "id": "b" * 32}]
        if "/deployments?" in path:
            return 200, [self.deployment]
        return 200, {"subdomain": target.PROJECT + ".pages.dev",
                     "latest_deployment": {"id": "first"},
                     "canonical_deployment": {"id": "first"}}


class Contracts(unittest.TestCase):
    def setUp(self):
        self.reader = Reader()
        self.writer = Mock(account=self.reader.account)
        self.probe = Mock()
        self.state = patch.object(target, "inspect", side_effect=lambda reader: reader.state())
        self.state.start()
        self.addCleanup(self.state.stop)

    def test_domain_auto_creates_dns_no_extra_write_and_idempotent(self):
        def create(kind, zone, alias):
            self.assertEqual(kind, "domain")
            self.reader.domain, self.reader.dns = "active", "owned"
        self.writer.create.side_effect = create
        result = target.attach(self.reader, self.writer, target.HOST, self.probe)
        self.assertEqual(result["writes"], 1)
        self.assertFalse(result["gameReady"])
        self.assertEqual(self.probe.call_count, 4 * len(target.PATHS))
        self.assertEqual(target.attach(self.reader, self.writer, target.HOST, self.probe)["writes"], 0)
        self.writer.create.assert_called_once()

    def test_partial_domain_resume_only_missing_dns(self):
        self.reader.domain = "pending"
        def create(kind, zone, alias):
            self.assertEqual(kind, "dns")
            self.reader.dns = "owned"
        self.writer.create.side_effect = create
        self.assertEqual(target.attach(self.reader, self.writer, target.HOST, self.probe)["writes"], 1)
        self.writer.create.assert_called_once_with("dns", "b"*32, target.PROJECT + ".pages.dev")

    def test_wrong_deployment_or_failed_alias_no_write(self):
        self.reader.deployment["deployment_trigger"]["metadata"]["commit_hash"] = "0"*40
        with self.assertRaises(target.DomainError):
            target.attach(self.reader, self.writer, target.HOST, self.probe)
        self.reader.deployment["deployment_trigger"]["metadata"]["commit_hash"] = target.FIRST_SHA
        self.probe.side_effect = target.DomainError("denied")
        with self.assertRaises(target.DomainError):
            target.attach(self.reader, self.writer, target.HOST, self.probe)
        self.writer.create.assert_not_called()

    def test_fresh_holding_binds_sha_alias_and_single_canonical_deployment(self):
        sha = "c" * 40
        self.reader.deployment["deployment_trigger"] = {"type": "ad_hoc", "metadata": {
            "commit_hash": sha, "branch": "main", "commit_dirty": False}}
        self.reader.deployment["latest_stage"] = {"status": "success"}
        self.reader.deployment["is_skipped"] = False
        self.reader.deployment["url"] = "https://1234abcd.pawn-action-staging.pages.dev"
        state, _, _, _ = target.inventory(self.reader, self.probe, fresh_sha=sha)
        self.assertEqual(state["pages"], "owned")
        for bad_sha, url in (("d"*40, self.reader.deployment["url"]),
                             ("bad", self.reader.deployment["url"]),
                             (sha, "https://1234abcd.foreign.pages.dev"),
                             (sha, "https://1234abcd.pawn-action-staging.pages.dev.evil.invalid")):
            self.reader.deployment["url"] = url
            with self.assertRaises(target.DomainError):
                target.attach(self.reader, self.writer, target.HOST, self.probe, fresh_sha=bad_sha)
        self.writer.create.assert_not_called()
        self.reader.deployment["url"] = "https://1234abcd.pawn-action-staging.pages.dev"
        for field, value in (("branch", "other"), ("commit_dirty", True)):
            metadata = self.reader.deployment["deployment_trigger"]["metadata"]
            old = metadata[field]
            metadata[field] = value
            with self.assertRaises(target.DomainError):
                target.inventory(self.reader, self.probe, fresh_sha=sha)
            metadata[field] = old

    def test_fresh_mode_requires_exact_first_attempt_workflow_context(self):
        env = {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
               "GITHUB_REPOSITORY": "evilsysadmin/shadowops-infra", "GITHUB_JOB": "deploy-locked",
               "GITHUB_WORKFLOW_REF": "evilsysadmin/shadowops-infra/.github/workflows/pawn-action-locked-pages-deploy.yml@refs/heads/main",
               "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": "a"*40}
        self.assertEqual(target.fresh_workflow_sha(env), "a"*40)
        for key in env:
            with self.assertRaises(target.DomainError):
                target.fresh_workflow_sha({**env, key: "invalid"})
        with patch.dict(target.os.environ, {}, clear=True), patch.object(target, "CloudflareReadClient") as reader:
            self.assertEqual(target.main(["attach-fresh", "--confirm", target.HOST]), 1)
            reader.assert_not_called()

    def test_wrong_confirmation_and_account_no_write(self):
        for confirm, account in (("other", self.reader.account), (target.HOST, "c"*32)):
            self.writer.account = account
            with self.assertRaises(target.DomainError):
                target.attach(self.reader, self.writer, confirm, self.probe)
        self.writer.create.assert_not_called()

    def test_audit_requires_attached_domain_and_surface(self):
        surface = Mock(return_value={"gameReady": False, "state": "locked"})
        with self.assertRaises(target.DomainError):
            target.audit(self.reader, self.probe, surface)
        surface.assert_not_called()
        self.reader.dns, self.reader.domain = "owned", "active"
        self.assertEqual(target.audit(self.reader, self.probe, surface)["state"], "locked")

    def test_same_provision_token_authorizes_exact_pages_and_dns_posts(self):
        writer = target.Writer({"CLOUDFLARE_ACCOUNT_ID": "a"*32,
                                "CLOUDFLARE_API_TOKEN": "read",
                                "PAWN_ACTION_PAGES_PROVISION_TOKEN": "write"})
        with patch.object(target.urllib.request, "build_opener") as opener:
            response = opener.return_value.open.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = target.json.dumps(
                {"success": True, "result": {"name": target.HOST}}).encode()
            for kind in ("domain", "dns"):
                writer.create(kind, "b"*32, target.PROJECT+".pages.dev")
            requests = [call.args[0] for call in opener.return_value.open.call_args_list]
            self.assertEqual(len(requests), 2)
            self.assertTrue(all(req.get_header("Authorization") == "Bearer write" for req in requests))
            self.assertTrue(requests[0].full_url.endswith("/pages/projects/"+target.PROJECT+"/domains"))
            self.assertTrue(requests[1].full_url.endswith("/zones/"+"b"*32+"/dns_records"))

    def test_provider_error_reports_only_codes_and_operation(self):
        import io
        from urllib.error import HTTPError
        body = target.json.dumps({"errors": [{"code": 10000, "message": "secret-value"},
                     {"code": "private-string"}, {"code": True}]}).encode()
        error = HTTPError("https://example.invalid", 403, "private-message",
                          {"CF-Ray": "private-ray"}, io.BytesIO(body))
        result = target.safe_write_error("dns", error)
        self.assertIn("operation=dns http=403", result)
        self.assertIn("api_codes=10000", result)
        self.assertIn("cf_ray_present=true", result)
        self.assertNotIn("private", result)
        self.assertNotIn("secret", result)

    def test_provider_error_non_json_and_oversize_never_logged(self):
        import io
        from urllib.error import HTTPError
        for body in (b"<html>private-body</html>", b"x"*16385):
            error = HTTPError("https://example.invalid", 403, "private-message",
                              {"CF-Mitigated": "challenge"}, io.BytesIO(body))
            result = target.safe_write_error("domain", error)
            self.assertIn("operation=domain http=403", result)
            self.assertIn("challenge=true", result)
            self.assertNotIn("private", result)
            self.assertNotIn("api_codes=", result)

    def test_writer_refuses_missing_or_same_credentials_and_foreign_target(self):
        writer = target.Writer({"CLOUDFLARE_ACCOUNT_ID": "a"*32,
                                "CLOUDFLARE_API_TOKEN": "read",
                                "PAWN_ACTION_PAGES_PROVISION_TOKEN": "read"})
        with patch.object(target.urllib.request, "build_opener") as opener:
            for kind, zone, alias in (("domain", "b"*32, target.PROJECT+".pages.dev"),
                                      ("dns", "b"*32, target.PROJECT+".pages.dev"),
                                      ("domain", "b"*32, "foreign.pages.dev"),
                                      ("delete", "b"*32, target.PROJECT+".pages.dev")):
                with self.assertRaises(target.DomainError):
                    writer.create(kind, zone, alias)
            opener.assert_not_called()


if __name__ == "__main__":
    unittest.main()
