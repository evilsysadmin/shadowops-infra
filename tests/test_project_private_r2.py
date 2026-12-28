"""Offline private R2 bucket custody: no real provider or credential access."""
import io
import json
from pathlib import Path
import sys
import unittest
import urllib.error
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_private_r2 as r2

ROOT = Path(__file__).resolve().parents[1]
BUCKET = "blackprotocol-staging-private"
ENV = {"CLOUDFLARE_ACCOUNT_ID": "f" * 32, "PAGES_PROVISION_TOKEN": "provision-secret"}


class Fake:
    """Answers by path, records every call; state flips to owned after create."""

    def __init__(self, *, exists=False, managed=None, custom=None, name=BUCKET, after=None):
        self.bucket = BUCKET
        self.root = "/accounts/" + "f" * 32 + "/r2/buckets/" + BUCKET
        self.exists, self.name = exists, name
        self.managed = {"enabled": False} if managed is None else managed
        self.custom = {"domains": []} if custom is None else custom
        self.after = after or {}
        self.calls = []

    def get(self, path):
        self.calls.append(("GET", path))
        if path == self.root:
            return {"name": self.name} if self.exists else None
        if path.endswith("/managed"):
            return self.managed
        return self.custom

    def create(self):
        self.calls.append(("POST", BUCKET))
        self.exists = True
        for key, value in self.after.items():
            setattr(self, key, value)


def http_error(code, body):
    return urllib.error.HTTPError("https://api.cloudflare.com", code, "x", {},
                                  io.BytesIO(json.dumps(body).encode()))


class Response(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class TargetTests(unittest.TestCase):
    def test_black_protocol_bucket_comes_from_the_descriptor(self):
        self.assertEqual(r2.target("shadowops-black-protocol"),
                         {"project": "shadowops-black-protocol", "bucket": BUCKET})

    def test_projects_without_the_profile_are_refused(self):
        for project in ("pawn-action", "tactical-shadowops", "football-of-matthias", "unknown"):
            with self.subTest(project=project), self.assertRaises(r2.BucketError):
                r2.target(project)

    def test_client_refuses_reserved_or_unpatterned_buckets_and_missing_secrets(self):
        for bucket in ("pawn-action-staging-private", "chess-studio-assets", "blackprotocol-staging",
                       "Blackprotocol-staging-private", "x" * 60 + "-staging-private"):
            with self.subTest(bucket=bucket), self.assertRaises(r2.BucketError):
                r2.Client(ENV, bucket)
        for env in ({**ENV, "PAGES_PROVISION_TOKEN": ""}, {**ENV, "CLOUDFLARE_ACCOUNT_ID": "acct"}):
            with self.assertRaises(r2.BucketError):
                r2.Client(env, BUCKET)


class CustodyTests(unittest.TestCase):
    def test_absent_bucket_is_pending_not_private(self):
        fake = Fake()
        self.assertEqual(r2.inspect(fake)["bucket"], "absent")
        self.assertFalse(r2.inspect(fake)["private"])

    def test_public_or_foreign_bucket_is_refused(self):
        for fake in (Fake(exists=True, managed={"enabled": True}),
                     Fake(exists=True, managed={}),
                     Fake(exists=True, custom={"domains": [{"domain": "x", "enabled": False}]}),
                     Fake(exists=True, custom={}),
                     Fake(exists=True, name="other")):
            with self.assertRaises(r2.BucketError):
                r2.inspect(fake)

    def test_create_once_posts_once_and_rechecks_privacy(self):
        fake = Fake()
        self.assertEqual(r2.create_once(fake, BUCKET)["state"], "created-private")
        self.assertEqual([c for c in fake.calls if c[0] == "POST"], [("POST", BUCKET)])
        self.assertEqual(fake.calls[-3:], [("GET", fake.root), ("GET", fake.root + "/domains/managed"),
                                           ("GET", fake.root + "/domains/custom")])

    def test_already_private_makes_no_write(self):
        fake = Fake(exists=True)
        self.assertEqual(r2.create_once(fake, BUCKET),
                         {"bucket": BUCKET, "state": "already-private", "private": True, "writes": 0})
        self.assertNotIn("POST", [c[0] for c in fake.calls])

    def test_wrong_confirmation_or_unsafe_state_refuses_before_post(self):
        fake = Fake()
        with self.assertRaises(r2.BucketError):
            r2.create_once(fake, "blackprotocol-staging")
        self.assertEqual(fake.calls, [])
        public = Fake(exists=True, managed={"enabled": True})
        with self.assertRaises(r2.BucketError):
            r2.create_once(public, BUCKET)
        self.assertNotIn("POST", [c[0] for c in public.calls])

    def test_public_after_create_is_reported_not_repaired(self):
        fake = Fake(after={"managed": {"enabled": True}})
        with self.assertRaises(r2.BucketError):
            r2.create_once(fake, BUCKET)
        self.assertEqual([c for c in fake.calls if c[0] == "POST"], [("POST", BUCKET)])


class ClientHttpTests(unittest.TestCase):
    def client(self):
        return r2.Client(ENV, BUCKET)

    def test_get_allowlist_and_no_such_bucket_only(self):
        client = self.client()
        with self.assertRaises(r2.BucketError):
            client.get("/accounts/" + "f" * 32 + "/r2/buckets")
        with patch.object(client._opener, "open",
                          side_effect=http_error(404, {"success": False, "errors": [{"code": 10006}]})):
            self.assertIsNone(client.get(client.root))
        with patch.object(client._opener, "open",
                          side_effect=http_error(404, {"success": False, "errors": [{"code": 7003}]})):
            with self.assertRaises(r2.BucketError):
                client.get(client.root)
        with patch.object(client._opener, "open",
                          side_effect=http_error(403, {"errors": [{"code": 10000, "message": "secret detail"}]})):
            with self.assertRaisesRegex(r2.BucketError, r"HTTP 403\) API 10000$"):
                client.get(client.root + "/domains/managed")

    def test_create_sends_exact_name_once_and_never_leaks_provider_text(self):
        client = self.client()
        body = json.dumps({"success": True, "result": {"name": BUCKET}}).encode()
        with patch.object(client._opener, "open", return_value=Response(body)) as opened:
            self.assertEqual(client.create(), {"name": BUCKET})
        request = opened.call_args.args[0]
        self.assertEqual((request.get_method(), request.full_url, json.loads(request.data)),
                         ("POST", r2.API + client.collection, {"name": BUCKET}))
        with self.assertRaises(r2.BucketError):
            client.create()
        conflict = self.client()
        with patch.object(conflict._opener, "open",
                          side_effect=http_error(409, {"errors": [{"code": 10004, "message": "secret detail"}]})):
            with self.assertRaises(r2.BucketError) as caught:
                conflict.create()
        self.assertNotIn("secret detail", str(caught.exception))

    def test_create_timeout_is_unknown_outcome(self):
        client = self.client()
        with patch.object(client._opener, "open", side_effect=TimeoutError()):
            with self.assertRaisesRegex(r2.BucketError, "outcome unknown"):
                client.create()
        with self.assertRaises(r2.BucketError):
            client.create()

    def test_create_must_confirm_exact_bucket(self):
        client = self.client()
        body = json.dumps({"success": True, "result": {"name": "other"}}).encode()
        with patch.object(client._opener, "open", return_value=Response(body)):
            with self.assertRaises(r2.BucketError):
                client.create()


class CliAndWorkflowTests(unittest.TestCase):
    def test_plan_is_offline_and_prints_no_secret_values(self):
        out = io.StringIO()
        with patch("sys.stdout", out), patch.object(r2, "Client") as client:
            self.assertEqual(r2.main(["shadowops-black-protocol", "plan"], env=ENV), 0)
        client.assert_not_called()
        self.assertIn(BUCKET, out.getvalue())
        self.assertNotIn("provision-secret", out.getvalue())

    def test_create_requires_exact_confirmation_before_any_client(self):
        err = io.StringIO()
        with patch("sys.stderr", err), patch.object(r2, "Client") as client:
            self.assertEqual(r2.main(["shadowops-black-protocol", "create",
                                      "--confirm-bucket", "blackprotocol-staging"], env=ENV), 1)
        client.assert_not_called()

    def test_workflow_is_manual_main_only_and_scopes_the_secret(self):
        text = (ROOT / ".github/workflows/project-private-r2-bucket.yml").read_text()
        self.assertIn("github.ref == 'refs/heads/main'", text)
        self.assertIn("name: staging", text)
        self.assertIn('= "$GITHUB_SHA"', text)
        self.assertNotIn("secrets[", text)
        self.assertNotIn(" CLOUDFLARE_API_TOKEN:", text)
        import project_onboarding as onboarding
        profile = sorted(name for name, item in onboarding.catalog().items()
                         if item.get("release", {}).get("profile") == r2.PROFILE)
        self.assertEqual(profile, ["shadowops-black-protocol"])
        import re
        pairs = re.findall(r"inputs\.project == '([a-z0-9-]+)' && secrets\.([A-Z0-9_]+)\)", text)
        expected=[(name, "CLOUDFLARE_API_TOKEN") for name in profile]
        expected.append(("tactics-of-matthias","SHADOWOPS_STAGING_R2_PROVISION_TOKEN"))
        self.assertEqual(pairs, expected)
        self.assertEqual(text.count("secrets.CLOUDFLARE_API_TOKEN"), len(profile))
        self.assertEqual(text.count("secrets.SHADOWOPS_"), 1)
        self.assertEqual(text.count("registered-r2-bucket-admission"),2)
        self.assertIn("github.actor == 'github-actions[bot]'",text)
        self.assertIn("inputs.infra_sha == github.sha",text)
        self.assertNotIn("${{ inputs.", text.split("run: |", 1)[1])


if __name__ == "__main__":
    unittest.main()
