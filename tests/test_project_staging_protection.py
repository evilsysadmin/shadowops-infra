import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_staging_protection as protection

NAME = "tactical-staging"
HOST = "staging.tactical.shadowops.dpdns.org"
ALIAS = NAME + ".pages.dev"


def snapshot():
    return {"subdomain": ALIAS,
            "canonical_deployment": {"url": "https://abc." + ALIAS},
            "latest_deployment": {"url": "https://def." + ALIAS},
            "deployment_configs": {mode: {"fail_open": False,
                "compatibility_flags": ["global_fetch_strictly_public"]}
                for mode in ("production", "preview")}}


def read(url, *, body=False):
    if body:
        return 200, ("https://" + HOST + "/?shadowops=central").encode()
    return (404 if ".pages.dev/" in url else 401), b""


class ProtectionTests(unittest.TestCase):
    def observe(self, project, reader):
        return protection.observe(project, project_name=NAME, hostname=HOST,
                                  audience="tactical", reader=reader)

    def test_guest_and_login_evidence_not_authenticated_health(self):
        reader = Mock(side_effect=read)
        result = self.observe(snapshot(), reader)
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["guest_denial"], "observed")
        self.assertEqual(result["login_entry"], "observed")
        self.assertEqual(result["authenticated_access"], "not-verified")
        self.assertEqual(result["deployment"], "not-verified")
        self.assertEqual(reader.call_count, 10)
        self.assertEqual(reader.call_args.args[0], protection.ISSUER + "/login?app=tactical")

    def test_foreign_alias_or_fail_open_never_probed(self):
        for url in ("https://evil.example/", "https://abc." + ALIAS + ":443/",
                    "https://abc." + ALIAS + "/other", "http://abc." + ALIAS):
            project = snapshot()
            project["canonical_deployment"]["url"] = url
            reader = Mock()
            self.assertEqual(self.observe(project, reader)["status"], "blocked")
            reader.assert_not_called()
        project = snapshot()
        project["deployment_configs"]["preview"]["fail_open"] = True
        reader = Mock()
        self.assertEqual(self.observe(project, reader)["status"], "blocked")
        reader.assert_not_called()

    def test_redirect_or_wrong_login_target_blocks(self):
        self.assertEqual(self.observe(snapshot(), Mock(return_value=(302, b"")))["reason"],
                         "guest-denial-mismatch")
        def wrong(url, *, body=False):
            return (200, b"https://other.example/?shadowops=central") if body else read(url)
        result = self.observe(snapshot(), wrong)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["guest_denial"], "observed")
        self.assertEqual(result["login_entry"], "not-verified")
        self.assertIsNone(protection.NoRedirect().redirect_request(None, None, 302, "", {}, "https://other.example"))

    def test_unavailable_evidence_is_sanitized(self):
        result = self.observe(snapshot(), Mock(side_effect=OSError("private detail")))
        self.assertEqual(result["status"], "blocked")
        self.assertNotIn("private detail", str(result))
