import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import tactical_staging_publish as p

PROJECT = {"subdomain": "tactical-staging.pages.dev",
           "deployment_configs": {"production": {"env_vars": {p.KEY: {"type": "secret_text"}}}},
           "latest_deployment": {"url": "https://abcd1234.tactical-staging.pages.dev"}}


class DomainPropagationTests(unittest.TestCase):
    def test_waits_for_transient_alias_before_any_write(self):
        client = Mock()
        probe = Mock(side_effect=[503, 404, 404, 404] + [404] * 4)
        sleep = Mock()
        with patch.object(p, "require_private", return_value=PROJECT):
            self.assertEqual(p.domain_preflight(client, probe, sleep=sleep), PROJECT)
        sleep.assert_called_once_with(5)
        client.write.assert_not_called()

    def test_public_or_redirect_alias_blocks_immediately(self):
        for status in (200, 302, 401, 403):
            client, sleep = Mock(), Mock()
            with patch.object(p, "require_private", return_value=PROJECT):
                with self.assertRaises(p.DomainBlocked) as exc:
                    p.attach_domain(client, lambda _: status, sleep=sleep)
            self.assertEqual(exc.exception.stage, "alias-guest")
            self.assertEqual(exc.exception.observed, str(status))
            client.write.assert_not_called()
            sleep.assert_not_called()

    def test_unavailable_alias_exhausts_bounded_window(self):
        client, sleep = Mock(), Mock()
        with patch.object(p, "require_private", return_value=PROJECT):
            with self.assertRaises(p.DomainBlocked) as exc:
                p.attach_domain(client, lambda _: 503, attempts=2, sleep=sleep)
        self.assertEqual(exc.exception.observed, "503")
        sleep.assert_called_once_with(5)
        client.write.assert_not_called()

    def test_provider_rejection_only_exposes_numeric_codes(self):
        for message, expected in (("Cloudflare write rejected (HTTP 400) API 1004", "1004"),
                                  ("provider secret should not escape", None)):
            operation = Mock(side_effect=p.ProvisionError(message))
            with self.assertRaises(p.DomainBlocked) as exc:
                p.domain_call("domain-create", operation)
            self.assertEqual(exc.exception.provider_code, expected)
            self.assertNotIn(message, str(exc.exception))

    def test_missing_deployment_retries_but_foreign_alias_fails(self):
        missing = {**PROJECT, "latest_deployment": None}
        sleep = Mock()
        with patch.object(p, "require_private", side_effect=[missing, PROJECT]):
            self.assertEqual(p.domain_preflight(Mock(), lambda _: 404, sleep=sleep), PROJECT)
        sleep.assert_called_once_with(5)
        foreign = {**PROJECT, "latest_deployment": {"url": "https://foreign.example"}}
        with patch.object(p, "require_private", return_value=foreign):
            with self.assertRaises(p.DomainBlocked):
                p.domain_preflight(Mock(), lambda _: 404, sleep=Mock())
