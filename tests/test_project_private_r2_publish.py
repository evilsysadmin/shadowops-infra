"""Offline immutable upload: fake S3 and bucket inventory, no network."""
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
import urllib.error
import zipfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_private_r2_package as package
import project_private_r2_publish as publish

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "shadowops-black-protocol"
BUCKET = "blackprotocol-staging-private"
SHA = "e" * 40
EXPORT = {"index.html": b"<html>godot</html>", "index.js": b"var Engine;",
          "index.wasm": b"\0asm" + b"w" * 64, "index.pck": b"GDPC" + b"p" * 32}


class ProviderError(Exception):
    def __init__(self, code):
        self.response = {"Error": {"Code": code, "Message": "secret detail"}}


class FakeS3:
    def __init__(self, objects=None, fail_put=None):
        self.objects = dict(objects or {})
        self.puts = []
        self.fail_put = fail_put

    def list_objects_v2(self, **args):
        assert args["Bucket"] == BUCKET
        return {"IsTruncated": False,
                "Contents": [{"Key": k, "Size": len(v)} for k, v in sorted(self.objects.items())]}

    def get_object(self, Bucket, Key):
        return {"Body": io.BytesIO(self.objects[Key])}

    def put_object(self, Bucket, Key, Body, ContentLength, ContentType, IfNoneMatch):
        assert (Bucket, IfNoneMatch) == (BUCKET, "*")
        if self.fail_put:
            raise ProviderError(self.fail_put)
        data = Body.read()
        assert len(data) == ContentLength
        self.puts.append((Key, ContentType))
        self.objects[Key] = data


class Bucket:
    def __init__(self, public=False):
        self.bucket = BUCKET
        self.root = "/r2/" + BUCKET
        self.public = public

    def get(self, path):
        if path == self.root:
            return {"name": BUCKET}
        if path.endswith("/managed"):
            return {"enabled": self.public}
        return {"domains": []}


class PublishTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        path = self.dir / "web.zip"
        with zipfile.ZipFile(path, "w") as out:
            for name, data in EXPORT.items():
                out.writestr(name, data)
        digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        self.receipt = {"runId": 5, "artifactId": 7, "digest": digest,
                        "name": "blackprotocol-staging-" + SHA}
        self.proof = {"source_sha": SHA, "run_id": 5, "artifact_id": 7,
                      "artifact_digest": digest, "artifact_name": "blackprotocol-staging-" + SHA}
        self.candidate = self.dir / "candidate"
        package.prepare(PROJECT, path, SHA, self.receipt, self.candidate)
        self.manifest, self.entries = publish.entries_for(PROJECT, self.candidate, SHA)

    def tearDown(self):
        self.tmp.cleanup()

    def test_uploads_create_only_then_reuses_identical_objects(self):
        s3 = FakeS3()
        result = publish.publish(s3, Bucket(), self.manifest, self.entries)
        self.assertEqual((result["created"], result["reused"]), (4, 0))
        release = self.manifest["release"]
        self.assertEqual(sorted(k for k, _ in s3.puts),
                         sorted("releases/" + release + "/" + n for n in EXPORT))
        self.assertIn(("releases/" + release + "/index.wasm", "application/wasm"), s3.puts)
        again = publish.publish(s3, Bucket(), self.manifest, self.entries)
        self.assertEqual((again["created"], again["reused"]), (0, 4))
        self.assertEqual(len(s3.puts), 4)

    def test_existing_object_must_be_identical_and_is_never_overwritten(self):
        key = "releases/" + self.manifest["release"] + "/index.js"
        s3 = FakeS3({key: b"X" * len(EXPORT["index.js"])})
        with self.assertRaisesRegex(publish.PublishError, "SHA-256 mismatch"):
            publish.publish(s3, Bucket(), self.manifest, self.entries)
        self.assertEqual(s3.puts, [])
        s3 = FakeS3({key: b"short"})
        with self.assertRaises(publish.PublishError):
            publish.publish(s3, Bucket(), self.manifest, self.entries)
        self.assertEqual(s3.puts, [])

    def test_foreign_objects_budget_and_privacy_stop_before_writes(self):
        for s3, bucket in ((FakeS3({"current.json": b"{}"}), Bucket()),
                           (FakeS3({"releases/" + "a" * 16 + "/evil.html": b"x"}), Bucket()),
                           (FakeS3(), Bucket(public=True))):
            with self.assertRaises(Exception):
                publish.publish(s3, bucket, self.manifest, self.entries)
            self.assertEqual(s3.puts, [])
        with patch.object(publish, "MAX_BUCKET_BYTES", 10):
            s3 = FakeS3()
            with self.assertRaisesRegex(publish.PublishError, "budget"):
                publish.publish(s3, Bucket(), self.manifest, self.entries)
            self.assertEqual(s3.puts, [])

    def test_local_change_or_uncertain_put_stops_without_retry(self):
        (self.candidate / "runtime/index.js").write_bytes(b"var Other;!")
        with self.assertRaises(publish.PublishError):
            publish.publish(FakeS3(), Bucket(), self.manifest, self.entries)
        (self.candidate / "runtime/index.js").write_bytes(EXPORT["index.js"])
        s3 = FakeS3(fail_put="InternalError")
        with self.assertRaisesRegex(publish.PublishError, "uncertain") as caught:
            publish.publish(s3, Bucket(), self.manifest, self.entries)
        self.assertNotIn("secret detail", str(caught.exception))

    def test_receipt_and_bucket_must_match(self):
        publish.require_receipt(self.manifest, self.proof)
        for key in self.proof:
            with self.subTest(key=key), self.assertRaises(publish.PublishError):
                publish.require_receipt(self.manifest, {**self.proof, key: "other"})
        other = Bucket()
        other.bucket = "another-staging-private"
        with self.assertRaises(publish.PublishError):
            publish.publish(FakeS3(), other, self.manifest, self.entries)


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class CredentialTests(unittest.TestCase):
    ENV = {"CLOUDFLARE_ACCOUNT_ID": "f" * 32, "PAGES_PROVISION_TOKEN": "token-value"}

    def opener(self, *answers):
        calls = []

        class Opener:
            def open(_, request, timeout):
                calls.append(request.full_url)
                answer = answers[len(calls) - 1]
                if isinstance(answer, Exception):
                    raise answer
                return Response(json.dumps(answer).encode())
        return Opener(), calls

    def test_user_or_account_token_derives_s3_keys(self):
        good = {"success": True, "result": {"id": "a" * 32, "status": "active"}}
        expected = ("a" * 32, hashlib.sha256(b"token-value").hexdigest())
        opener, calls = self.opener(good)
        self.assertEqual(publish.derived_credentials(self.ENV, opener=opener), expected)
        denied = urllib.error.HTTPError("u", 401, "x", {}, io.BytesIO(b"{}"))
        opener, calls = self.opener(denied, good)
        self.assertEqual(publish.derived_credentials(self.ENV, opener=opener), expected)
        self.assertTrue(calls[1].endswith("/accounts/" + "f" * 32 + "/tokens/verify"))

    def test_inactive_missing_or_rejected_tokens_fail(self):
        inactive = {"success": True, "result": {"id": "a" * 32, "status": "disabled"}}
        opener, _ = self.opener(inactive)
        with self.assertRaises(publish.PublishError):
            publish.derived_credentials(self.ENV, opener=opener)
        denied = urllib.error.HTTPError("u", 401, "x", {}, io.BytesIO(b"{}"))
        opener, _ = self.opener(denied, denied)
        with self.assertRaises(publish.PublishError):
            publish.derived_credentials(self.ENV, opener=opener)
        with self.assertRaises(publish.PublishError):
            publish.derived_credentials({**self.ENV, "PAGES_PROVISION_TOKEN": ""})


class CliAndWorkflowTests(unittest.TestCase):
    def test_upload_needs_the_exact_release_confirmation(self):
        manifest = {"release": "0123456789abcdef", "files": {}}
        with patch.object(publish, "admitted_candidate", return_value=(manifest, {})), \
             patch.object(publish, "entries_for", return_value=(manifest, {})), \
             patch.object(publish, "require_receipt"), \
             patch.object(publish, "require_private"), \
             patch.object(publish.private_r2, "Client"), \
             patch.object(publish, "s3_client") as s3, \
             patch.object(publish, "publish") as upload, \
             patch("sys.stderr", io.StringIO()) as err:
            code = publish.main([PROJECT, "upload", "--source-sha", SHA, "--candidate", "/nonexistent",
                                 "--confirm-release", "releases/ffffffffffffffff"], env={})
        self.assertEqual(code, 1)
        upload.assert_not_called()
        self.assertIn("releases/0123456789abcdef", err.getvalue())

    def test_tactics_upload_stale_admission_cannot_open_bucket(self):
        with patch("staging_dispatch.admit_registered_r2_release",side_effect=ValueError("rejected")), \
             patch.object(publish,"admitted_candidate") as artifact, patch.object(publish.private_r2,"Client") as bucket, \
             patch("sys.stderr",io.StringIO()):
            code=publish.main(["tactics-of-matthias","upload","--source-sha",SHA,"--candidate","/nonexistent",
                               "--confirm-release","releases/0123456789abcdef"],env={})
        self.assertEqual(code,1)
        artifact.assert_not_called();bucket.assert_not_called()

    def test_workflow_is_manual_main_only_and_scopes_the_token(self):
        text = (ROOT / ".github/workflows/project-private-r2-release.yml").read_text()
        self.assertIn("github.ref == 'refs/heads/main'", text)
        self.assertIn("name: staging", text)
        self.assertIn('= "$GITHUB_SHA"', text)
        self.assertNotIn("secrets[", text)
        self.assertNotIn("CLOUDFLARE_API_TOKEN", text)
        pairs = re.findall(r"inputs\.project == '([a-z0-9-]+)' && secrets\.([A-Z0-9_]+)\)", text)
        self.assertEqual(pairs, [(PROJECT, "SHADOWOPS_SHADOWOPS_BLACK_PROTOCOL_PAGES_PROVISION_TOKEN"),
                                 ("tactics-of-matthias","SHADOWOPS_STAGING_R2_PROVISION_TOKEN")])
        self.assertEqual(text.count("registered-r2-release-admission"),2)
        self.assertIn("inputs.infra_sha == github.sha",text)
        self.assertNotIn("${{ inputs.", text.split("run: |", 1)[1])



class ProfileIsolationTests(unittest.TestCase):
    def test_inventory_accepts_only_the_selected_profile(self):
        release = "a" * 16
        godot = "releases/" + release + "/index.wasm"
        vite = "releases/" + release + "/assets/index-C392E1Y7.js"
        self.assertTrue(publish.valid_key(package.private_r2.PROFILE, godot))
        self.assertFalse(publish.valid_key(package.private_r2.PROFILE, vite))
        self.assertTrue(publish.valid_key(package.private_r2.VITE_PROFILE, vite))
        self.assertFalse(publish.valid_key(package.private_r2.VITE_PROFILE, godot))
        self.assertEqual(publish.inventory(FakeS3({vite: b"vite"}), BUCKET,
                                          package.private_r2.VITE_PROFILE), {vite: 4})
        with self.assertRaises(publish.PublishError):
            publish.inventory(FakeS3({godot: b"wasm"}), BUCKET, package.private_r2.VITE_PROFILE)
        with self.assertRaises(publish.PublishError):
            publish.inventory(FakeS3({vite: b"vite"}), BUCKET, package.private_r2.PROFILE)
        for key in ("releases/" + release + "/assets/../index.js",
                    "releases/" + release + "/assets/private-abcdefgh.json",
                    "releases/" + release + "/assets/index-C392E1Y7.js.map"):
            self.assertFalse(publish.valid_key(package.private_r2.VITE_PROFILE, key))

if __name__ == "__main__":
    unittest.main()
