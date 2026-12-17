"""Offline-only tests for immutable Pawn Action PRIVATE R2 publishing."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pawn_action_private_r2_publish as pub
import pawn_action_web_package as pkg
from pawn_action_source_admission import AdmissionError
from cloudflare_control_plane import InventoryError

SHA = "a" * 40
ROOT = "pawn-action/releases/"


def candidate(root: Path, *, extra: dict | None = None):
    content = {"index.html": b"<html>Private Pawn Action</html>",
               "index.js": b"console.log('private')",
               "index.wasm": b"\0asm" + b"w" * 16,
               "index.pck": b"p" * 1024,
               "index.audio.worklet.js": b"worklet"}
    content.update(extra or {})
    archive = root / "source.zip"
    with zipfile.ZipFile(archive, "w") as out:
        for name, data in sorted(content.items()):
            out.writestr(name, data)
    digest = "sha256:" + hashlib.sha256(archive.read_bytes()).hexdigest()
    out = root / "candidate"
    manifest = pkg.prepare(archive, digest, SHA, 42, 43, out)
    receipt = {"source_sha": SHA, "run_id": 42, "artifact_id": 43,
               "artifact_digest": digest, "visual_artifact_id": 44,
               "visual_artifact_digest": "sha256:" + "b" * 64}
    return out, manifest, receipt


class FakePrivateReader:
    account = "a" * 32

    def __init__(self, state="private", *, change_after=0):
        self.state = state
        self.calls = []
        self.change_after = change_after

    def get(self, path, *, allow_missing=False):
        self.calls.append(path)
        root = f"/accounts/{self.account}/r2/buckets/{pub.BUCKET}"
        if path == root:
            if self.state == "absent":
                return 404, None
            return 200, {"name": pub.BUCKET}
        if path == root + "/domains/managed":
            # Switch to public when the second post-upload verification runs.
            inspected = sum(p == root for p in self.calls)
            return 200, {"enabled": self.state == "public" or
                         (self.change_after > 0 and inspected >= self.change_after)}
        if path == root + "/domains/custom":
            return 200, {"domains": [] if self.state != "custom" else
                         [{"domain": "public.example", "enabled": False}]}
        raise AssertionError(path)


class Collision(Exception):
    response = {"Error": {"Code": "PreconditionFailed"}}


class FakeS3:
    def __init__(self, objects=None):
        self.objects = dict(objects or {})
        self.puts = []
        self.reads = []
        self.lists = []
        self.conflict = False
        self.broken = False

    def list_objects_v2(self, **opts):
        assert opts["Bucket"] == pub.BUCKET
        self.lists.append(opts)
        if self.broken:
            return {"IsTruncated": True, "Contents": [],
                    "NextContinuationToken": "loop"}
        return {"IsTruncated": False,
                "Contents": [{"Key": k, "Size": len(v)} for k, v in self.objects.items()]}

    def get_object(self, **opts):
        assert opts["Bucket"] == pub.BUCKET
        self.reads.append(opts["Key"])
        if opts["Key"] not in self.objects:
            raise KeyError("No such private object")
        body = self.objects[opts["Key"]]
        return {"Body": io.BytesIO(body), "ContentLength": len(body)}

    def put_object(self, **opts):
        assert opts["Bucket"] == pub.BUCKET
        assert opts["IfNoneMatch"] == "*"
        assert opts["Key"].startswith(ROOT)
        assert opts["Key"] != "pawn-action/current.json"
        payload = opts["Body"].read()
        assert len(payload) == opts["ContentLength"]
        self.puts.append(opts["Key"])
        if self.conflict or opts["Key"] in self.objects:
            raise Collision()
        self.objects[opts["Key"]] = payload


class PrivatePublisherTests(unittest.TestCase):
    def test_verified_private_bucket_create_once_readback_and_idempotency(self):
        with tempfile.TemporaryDirectory() as d:
            path, manifest, receipt = candidate(Path(d))
            reader, store = FakePrivateReader(), FakeS3()
            first = pub.publish(store, reader, path, SHA, receipt)
            self.assertEqual(first["bucket"], pub.BUCKET)
            self.assertEqual(first["created"], 5)
            self.assertEqual(first["reused"], 0)
            self.assertEqual(len(store.reads), 5)
            self.assertEqual(len(reader.calls), 6, "privacy checked before and after")
            self.assertTrue(all(name.startswith(ROOT) for name in store.objects))
            self.assertFalse(any("current.json" in name for name in store.objects))
            self.assertFalse(any("pawn-slug" in name for name in store.objects))
            self.assertFalse(any("chess-studio" in name for name in store.objects))
            second = pub.publish(store, reader, path, SHA, receipt)
            self.assertEqual(second["created"], 0)
            self.assertEqual(second["reused"], 5)
            self.assertEqual(len(store.puts), 5, "never overwrites existing")
            self.assertEqual(len(store.reads), 10)

    def test_public_absent_and_custom_domain_buckets_have_no_writes(self):
        with tempfile.TemporaryDirectory() as d:
            path, _, receipt = candidate(Path(d))
            for status in ("public", "absent", "custom"):
                with self.subTest(status=status):
                    store = FakeS3()
                    with self.assertRaises((AdmissionError, InventoryError)):
                        pub.publish(store, FakePrivateReader(status), path, SHA, receipt)
                    self.assertEqual(store.puts, [])
                    self.assertEqual(store.lists, [])

    def test_privacy_becomes_public_after_upload_fails_even_if_objects_exist(self):
        with tempfile.TemporaryDirectory() as d:
            path, _, receipt = candidate(Path(d))
            reader, store = FakePrivateReader(change_after=2), FakeS3()
            with self.assertRaises((AdmissionError, InventoryError)):
                pub.publish(store, reader, path, SHA, receipt)
            self.assertEqual(len(store.puts), 5)
            self.assertEqual(len(reader.calls), 5, "stop at failed managed-domain check")
            self.assertFalse(any("current.json" in key for key in store.objects))

    def test_receipt_mismatch_precedes_cloud_read_or_write(self):
        with tempfile.TemporaryDirectory() as d:
            path, _, receipt = candidate(Path(d))
            for key in ("source_sha", "run_id", "artifact_id",
                        "artifact_digest", "visual_artifact_id",
                        "visual_artifact_digest"):
                with self.subTest(field=key):
                    invalid = dict(receipt)
                    invalid[key] = ""
                    reader, store = FakePrivateReader(), FakeS3()
                    with self.assertRaises(AdmissionError):
                        pub.publish(store, reader, path, SHA, invalid)
                    self.assertEqual(reader.calls, [])
                    self.assertEqual(store.puts, [])

    def test_corrupt_existing_objects_prevent_all_new_uploads(self):
        with tempfile.TemporaryDirectory() as d:
            path, manifest, receipt = candidate(Path(d))
            key = manifest["files"]["index.html"]["key"]
            store = FakeS3({key: b"wrong-but-same-size-as-real"[
                :manifest["files"]["index.html"]["bytes"]].ljust(
                    manifest["files"]["index.html"]["bytes"], b"!")})
            with self.assertRaises(AdmissionError):
                pub.publish(store, FakePrivateReader(), path, SHA, receipt)
            self.assertEqual(store.puts, [])

    def test_corrupt_local_candidate_and_unsupported_godot_assets_block(self):
        with tempfile.TemporaryDirectory() as d:
            path, _, receipt = candidate(Path(d))
            (path / "runtime/index.pck").write_bytes(b"changed")
            with self.assertRaises(AdmissionError):
                pub.publish(FakeS3(), FakePrivateReader(), path, SHA, receipt)
        with tempfile.TemporaryDirectory() as d:
            path, _, receipt = candidate(Path(d), extra={"untrusted.js": b"x"})
            with self.assertRaises(AdmissionError):
                pub.publish(FakeS3(), FakePrivateReader(), path, SHA, receipt)

    def test_capacity_and_foreign_keys_reject_any_mutation(self):
        with tempfile.TemporaryDirectory() as d:
            path, _, receipt = candidate(Path(d))
            cases = [
                {ROOT + "a" * 16 + "/old": b"x" * 1},
                {"chess-studio-assets/legacy": b"x"},
                {"pawn-action/current.json": b"x"},
            ]
            for existing in cases[1:]:
                store = FakeS3(existing)
                with self.assertRaises(AdmissionError):
                    pub.publish(store, FakePrivateReader(), path, SHA, receipt)
                self.assertEqual(store.puts, [])
            _, entries = pub.entries_for(path, SHA)
            with self.assertRaises(AdmissionError):
                pub.budget({ROOT + "0" * 16 + "/old.bin": pub.MAX_BYTES}, entries)
            self.assertEqual(pub.BUCKET, "pawn-action-staging-private")

    def test_capacity_report_groups_exact_releases_without_authorizing_deletion(self):
        with tempfile.TemporaryDirectory() as d:
            path, manifest, _ = candidate(Path(d))
            _, entries = pub.entries_for(path, SHA)
            revision = "0" * 16
            existing = {ROOT + revision + "/index.pck": pub.MAX_BYTES,
                        ROOT + "1" * 16 + "/unknown.bin": 7}
            report = pub.capacity_report(existing, entries)
            self.assertEqual(report["existingBytes"], pub.MAX_BYTES + 7)
            self.assertEqual(report["shortfallBytes"], report["newBytes"] + 7)
            self.assertEqual(report["releases"], [
                {"release": revision, "bytes": pub.MAX_BYTES, "objects": 1,
                 "hasRequiredFiles": False}])
            self.assertEqual(report["unclassifiedBytes"], 7)
            self.assertFalse(report["deletionAuthorized"])
            self.assertEqual(report["writes"], 0)
            # Known candidate objects are counted once, not as new bytes.
            complete = {key: data["bytes"] for key, (_, data) in entries.items()}
            same = pub.capacity_report(complete, entries)
            self.assertEqual(same["newBytes"], 0)
            self.assertEqual(same["releases"][0]["release"], manifest["release"])
            self.assertTrue(same["releases"][0]["hasRequiredFiles"])

    def test_staging_budget_allows_current_release_and_warns_before_full(self):
        # Reproduce the observed December 17 failure without allocating large blobs.
        self.assertEqual(pub.MAX_BYTES, 1024**3)
        entries = {ROOT + "a" * 16 + "/index.pck": (None, {"bytes": 42337936})}
        existing = {ROOT + "b" * 16 + "/index.pck": 507107521}
        report = pub.capacity_report(existing, entries)
        self.assertEqual(report["projectedBytes"], 549445457)
        self.assertEqual(report["shortfallBytes"], 0)
        self.assertEqual(report["additionalFullReleaseSlotsEstimate"], 12)
        self.assertFalse(report["headroomWarning"])
        self.assertEqual(pub.budget(existing, entries)["projectedBytes"], 549445457)
        near_limit = {ROOT + "b" * 16 + "/index.pck": pub.MAX_BYTES - 2 * 42337936}
        with patch("builtins.print") as output:
            pub.budget(near_limit, entries)
            output.assert_called_once()
            line = output.call_args.args[0]
            self.assertTrue(line.startswith("PAWN_ACTION_PRIVATE_R2_HEADROOM "))
            warning = json.loads(line.split(" ", 1)[1])
            self.assertEqual(warning["additionalFullReleaseSlotsEstimate"], 1)
            self.assertTrue(warning["headroomWarning"])
            self.assertFalse(warning["deletionAuthorized"])
            self.assertEqual(warning["writes"], 0)
        with self.assertRaises(AdmissionError):
            pub.budget({ROOT + "b" * 16 + "/index.pck": pub.MAX_BYTES}, entries)

    def test_capacity_action_is_read_only_even_over_budget(self):
        with tempfile.TemporaryDirectory() as d:
            path, _, receipt = candidate(Path(d))
            env = {"GH_TOKEN": "fixture",
                   "CLOUDFLARE_ACCOUNT_ID": "a" * 32,
                   pub.WRITE_TOKEN: "provision-fixture"}
            store = FakeS3()
            with patch.object(pub, "GithubReader"), \
                 patch.object(pub, "admit", return_value=receipt), \
                 patch.object(pub, "private") as privacy, \
                 patch.object(pub, "create_client", return_value=store), \
                 patch.object(pub, "inventory", return_value={
                     ROOT + "0" * 16 + "/index.pck": pub.MAX_BYTES}), \
                 patch.object(pub, "publish") as publish, \
                 patch("builtins.print") as output:
                self.assertEqual(pub.main(["capacity", "--candidate", str(path),
                    "--source-sha", SHA], env), 0)
                publish.assert_not_called()
                self.assertEqual(privacy.call_count, 2)
                self.assertEqual(store.puts, [])
                self.assertEqual(store.reads, [])
                report = json.loads(output.call_args.args[0].split(" ", 1)[1])
                self.assertGreater(report["shortfallBytes"], 0)
                self.assertFalse(report["deletionAuthorized"])
            with patch.object(pub, "admit", side_effect=AdmissionError("not main")), \
                 patch.object(pub, "create_client") as client:
                self.assertEqual(pub.main(["capacity", "--candidate", str(path),
                    "--source-sha", SHA], env), 1)
                client.assert_not_called()

    def test_conditional_collision_same_bytes_is_allowed_only_after_SHA_readback(self):
        with tempfile.TemporaryDirectory() as d:
            path, _, receipt = candidate(Path(d))
            store = FakeS3()
            store.conflict = True
            with self.assertRaises(AdmissionError):
                pub.publish(store, FakePrivateReader(), path, SHA, receipt)
            self.assertEqual(len(store.puts), 1)
        with tempfile.TemporaryDirectory() as d:
            path, manifest, receipt = candidate(Path(d))
            class RacingS3(FakeS3):
                def put_object(self, **opts):
                    self.objects[opts["Key"]] = opts["Body"].read()
                    self.puts.append(opts["Key"])
                    raise Collision()
            store = RacingS3()
            pub.publish(store, FakePrivateReader(), path, SHA, receipt)
            self.assertEqual(len(store.puts), 5)
            self.assertEqual(len(store.reads), 5)

    def test_network_uncertainty_does_not_retry_or_log_secret(self):
        with tempfile.TemporaryDirectory() as d:
            path, _, receipt = candidate(Path(d))
            class Broken(FakeS3):
                def put_object(self, **opts):
                    self.puts.append(opts["Key"])
                    raise RuntimeError("private credential in cloud error")
            store = Broken()
            with self.assertRaises(AdmissionError) as ctx:
                pub.publish(store, FakePrivateReader(), path, SHA, receipt)
            self.assertNotIn("credential", str(ctx.exception))
            self.assertEqual(len(store.puts), 1)

    def test_inventory_failure_reports_only_fixed_diagnostics(self):
        for code, status, expected in (
                ("AccessDenied", 403, "access-denied"),
                ("InvalidAccessKeyId", 403, "invalid-access-key"),
                ("SignatureDoesNotMatch", 403, "signature-mismatch"),
                ("NoSuchBucket", 404, "bucket-or-jurisdiction-mismatch"),
                ("unknown-sensitive-value", 403, "http-403"),
                ("unknown-sensitive-value", 418, "unclassified-provider-error"),
                (["malformed"], 503, "http-503")):
            class Failed(FakeS3):
                def list_objects_v2(self, **opts):
                    self.lists.append(opts)
                    exc = RuntimeError("private-provider-details")
                    exc.response = {"Error": {"Code": code, "Message": "private-provider-details"},
                                    "ResponseMetadata": {"HTTPStatusCode": status}}
                    raise exc
            store = Failed()
            with self.assertRaises(AdmissionError) as ctx:
                pub.inventory(store)
            self.assertEqual(str(ctx.exception), "Private R2 inventory unavailable: " + expected)
            self.assertEqual(len(store.lists), 1)
            self.assertEqual(store.puts, [])
        self.assertEqual(pub.inventory_failure(RuntimeError("private-provider-details")),
                         "transport-or-client-error")

    def test_inventory_pagination_bad_cursor_fails_before_put(self):
        with tempfile.TemporaryDirectory() as d:
            path, _, receipt = candidate(Path(d))
            store = FakeS3()
            store.broken = True
            with self.assertRaises(AdmissionError):
                pub.publish(store, FakePrivateReader(), path, SHA, receipt)
            self.assertEqual(store.puts, [])

    def test_plan_and_apply_confirmation_require_no_cloud_before_source_admission(self):
        with tempfile.TemporaryDirectory() as d:
            path, manifest, receipt = candidate(Path(d))
            with patch.object(pub, "GithubReader") as github, \
                 patch.object(pub, "BucketInventory") as reader, \
                 patch.object(pub, "create_client") as client, \
                 patch.object(pub, "admit") as admission:
                self.assertEqual(pub.main(["plan", "--candidate", str(path),
                    "--source-sha", SHA], {}), 0)
                self.assertEqual(pub.main(["apply", "--candidate", str(path),
                    "--source-sha", SHA], {}), 1)
                github.assert_not_called()
                reader.assert_not_called()
                client.assert_not_called()
                admission.assert_not_called()
            # Wrong or stale current-main source must not open Cloudflare.
            with patch.object(pub, "GithubReader"), \
                 patch.object(pub, "admit", side_effect=AdmissionError("not main")), \
                 patch.object(pub, "BucketInventory") as reader:
                self.assertEqual(pub.main(["apply", "--candidate", str(path),
                    "--source-sha", SHA, "--confirm-immutable-upload",
                    ROOT + manifest["release"]], {"GH_TOKEN": "synthetic"}), 1)
                reader.assert_not_called()

    def test_apply_reuses_provisioning_token_only_after_source_admission(self):
        with tempfile.TemporaryDirectory() as d:
            path, manifest, receipt = candidate(Path(d))
            env = {"GH_TOKEN": "fixture",
                   "CLOUDFLARE_ACCOUNT_ID": "a" * 32,
                   pub.WRITE_TOKEN: "provision-fixture"}
            with patch.object(pub, "GithubReader"), \
                 patch.object(pub, "admit", return_value=receipt), \
                 patch.object(pub, "private") as privacy, \
                 patch.object(pub, "create_client", return_value=FakeS3()), \
                 patch.object(pub, "publish", return_value={"created": 5}) as publish:
                self.assertEqual(pub.main(["apply", "--candidate", str(path),
                    "--source-sha", SHA, "--confirm-immutable-upload",
                    ROOT + manifest["release"]], env), 0)
                reader = privacy.call_args.args[0]
                self.assertIsInstance(reader, pub.BucketInventory)
                self.assertEqual(reader.token, env[pub.WRITE_TOKEN])
                self.assertIs(publish.call_args.args[1], reader)

    def test_provisioning_token_cannot_double_as_s3_credential(self):
        env = {"CLOUDFLARE_ACCOUNT_ID": "a" * 32,
               pub.WRITE_TOKEN: "same-token",
               pub.S3_KEYS[0]: "same-token",
               pub.S3_KEYS[1]: "s3-secret"}
        with self.assertRaisesRegex(AdmissionError, "distinct"):
            pub.create_client(env)

    def test_missing_private_s3_credentials_fail_before_boto3(self):
        for env in (
            {}, {"CLOUDFLARE_ACCOUNT_ID": "a" * 32},
            {"CLOUDFLARE_ACCOUNT_ID": "a" * 32,
             "PAWN_ACTION_PRIVATE_R2_ACCESS_KEY_ID": "a"},
        ):
            with self.assertRaises(AdmissionError):
                pub.create_client(env)

    def test_cloudflare_token_derivation_uses_only_verified_active_token(self):
        token = 'fixture-token'
        def response(status='active', token_id='a' * 32):
            return io.BytesIO(json.dumps({'success': True, 'result': {
                'id': token_id, 'status': status}}).encode())
        opener = Mock()
        opener.open.return_value = response()
        key_id, secret = pub.derived_credentials(token, opener=opener)
        self.assertEqual(key_id, 'a' * 32)
        self.assertEqual(secret, hashlib.sha256(token.encode()).hexdigest())
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, 'https://api.cloudflare.com/client/v4/user/tokens/verify')
        self.assertEqual(request.get_header('Authorization'), 'Bearer ' + token)
        for data in (response(status='expired'), response(token_id='not-an-id'), io.BytesIO(b'invalid')):
            opener.open.return_value = data
            with self.assertRaisesRegex(AdmissionError, 'verification unavailable'):
                pub.derived_credentials(token, opener=opener)


if __name__ == "__main__":
    unittest.main()
