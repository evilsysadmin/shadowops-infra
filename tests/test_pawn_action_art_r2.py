"""Offline fail-closed tests for the separate Pawn Action art bucket."""
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pawn_action_art_r2 as art


class Reader:
    account = "a" * 32

    def __init__(self):
        self.public = False
        self.domains = []
        self.name = art.BUCKET

    def get(self, path, *, allow_missing=False):
        root = f"/accounts/{self.account}/r2/buckets/pawn-action"
        if path == root:
            return 200, {"name": self.name}
        if path == root + "/domains/managed":
            return 200, {"enabled": self.public}
        if path == root + "/domains/custom":
            return 200, {"domains": self.domains}
        raise AssertionError(path)


class Missing(Exception):
    response = {"Error": {"Code": "NoSuchKey"}}


class Store:
    def __init__(self):
        self.objects = {}
        self.puts = []

    def get_object(self, *, Bucket, Key):
        assert Bucket == "pawn-action"
        if Key not in self.objects:
            raise Missing()
        data = self.objects[Key]
        return {"Body": io.BytesIO(data), "ContentLength": len(data), "ContentType": "image/png"}

    def put_object(self, **args):
        assert args["Bucket"] == "pawn-action" and args["IfNoneMatch"] == "*"
        assert args["Key"] not in self.objects
        self.puts.append(args["Key"])
        self.objects[args["Key"]] = args["Body"]


class ArtTests(unittest.TestCase):
    def setUp(self):
        # Synthetic PNG header fixture; real bytes are separately hash-gated in CI.
        self.pack = {w: b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" +
                     struct.pack(">II", 2048, 2816) + b"\x08\x06\x00\x00\x00" +
                     w.encode() + b"0000" for w in art.HASHES}
        self.hashes = {w: hashlib.sha256(data).hexdigest() for w, data in self.pack.items()}
        self.patcher = patch.object(art, "HASHES", self.hashes)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.reader, self.store = Reader(), Store()

    def test_exact_bucket_and_public_surfaces(self):
        art.require_private(self.reader)
        for field, value in (("public", True), ("domains", [{"enabled": False}]), ("name", "chess-studio-assets")):
            reader = Reader()
            setattr(reader, field, value)
            with self.assertRaises(art.AdmissionError):
                art.require_private(reader)

    def test_complete_source_and_copy_idempotence(self):
        self.assertEqual(art.prepare(self.pack.__getitem__), self.pack)
        result = art.publish(self.reader, self.store, self.pack, "pawn-action")
        self.assertEqual(result["created"], 4)
        self.assertEqual(result["status"], "verified-copy-not-activated")
        self.assertEqual(art.publish(self.reader, self.store, self.pack, "pawn-action")["created"], 0)
        self.assertEqual(len(self.store.puts), 4)

    def test_mismatch_refused_before_any_write(self):
        self.store.objects[art.object_key("shotgun")] = b"wrong"
        with self.assertRaises(art.AdmissionError):
            art.publish(self.reader, self.store, self.pack, "pawn-action")
        self.assertEqual(self.store.puts, [])

    def test_bad_source_or_confirmation_refused(self):
        corrupted = dict(self.pack, pistol=b"wrong")
        for pack, confirmation in ((corrupted, "pawn-action"), (self.pack, "pawn-action-staging-private"),
                                   ({"pistol": self.pack["pistol"]}, "pawn-action")):
            with self.assertRaises(art.AdmissionError):
                art.publish(self.reader, self.store, pack, confirmation)
        self.assertEqual(self.store.puts, [])

    def test_owner_upload_reads_exact_keys_without_writes(self):
        for weapon, data in self.pack.items():
            name = f"matthias_{weapon}_godot_strict_8x11_256_v6.png"
            self.store.objects["matthias/strict-v6/" + name] = data
        result = art.verify_upload(self.reader, self.store)
        self.assertEqual(result["writes"], 0)
        self.assertEqual(len(result["assets"]), 4)
        self.assertEqual(self.store.puts, [])
        self.store.objects[art.object_key("pistol")] = self.pack["pistol"]
        result = art.verify_upload(self.reader, self.store)
        self.assertEqual(result["assets"]["matthias.pistol.full"]["key"], art.object_key("pistol"))
        self.store.objects["matthias_pistol_godot_strict_8x11_256_v6.png"] = b"wrong"
        with self.assertRaises(art.AdmissionError):
            art.verify_upload(self.reader, self.store)
        self.assertEqual(self.store.puts, [])

    def test_verify_upload_requires_confirmed_bucket_and_dedicated_s3(self):
        for bucket, mode in (("", "dedicated-s3"), (art.BUCKET, "cloudflare-token")):
            with self.subTest(bucket=bucket, mode=mode), \
                    patch.object(sys, "argv", ["art", "verify-upload", "--confirm-bucket", bucket]), \
                    patch.dict(art.os.environ, {"PAWN_ACTION_ASSETS_R2_AUTH_MODE": mode}), \
                    patch.object(art, "CloudflareReadClient"), \
                    patch.object(art, "require_private"), \
                    patch.object(art, "s3_client") as client:
                self.assertEqual(art.main(), 1)
                client.assert_not_called()

    def test_owner_upload_missing_fails_closed(self):
        with self.assertRaises(art.AdmissionError):
            art.verify_upload(self.reader, self.store)
        self.assertEqual(self.store.puts, [])

    def test_unknown_destination_error_is_not_absence(self):
        class Broken(Store):
            def get_object(self, **kwargs):
                raise PermissionError("denied")
        broken = Broken()
        with self.assertRaises(art.AdmissionError):
            art.publish(self.reader, broken, self.pack, "pawn-action")
        self.assertEqual(broken.puts, [])

    def test_temporary_credentials_scope_exact_bucket_keys_and_ttl(self):
        class Response(io.BytesIO):
            status = 200
        class Opener:
            def __init__(self):
                self.requests = []
            def open(self, request, *, timeout):
                self.requests.append(request)
                if len(self.requests) == 1:
                    result = {"status": "active", "id": "b" * 32}
                else:
                    result = {"accessKeyId": "fixture-id", "secretAccessKey": "fixture-key",
                              "sessionToken": "fixture-session"}
                return Response(json.dumps({"success": True, "result": result}).encode())
        opener = Opener()
        creds = art.temporary_credentials("fixture-token", self.reader.account, opener=opener)
        self.assertEqual(creds, ("fixture-id", "fixture-key", "fixture-session"))
        verify, mint = opener.requests
        self.assertEqual(verify.full_url, "https://api.cloudflare.com/client/v4/user/tokens/verify")
        self.assertEqual(mint.full_url, "https://api.cloudflare.com/client/v4/accounts/" +
                         self.reader.account + "/r2/temp-access-credentials")
        self.assertEqual(mint.get_method(), "POST")
        self.assertEqual(json.loads(mint.data), {
            "bucket": "pawn-action", "parentAccessKeyId": "b" * 32,
            "ttlSeconds": 900, "permission": "object-read-write",
            "objects": [art.object_key(w) for w in art.HASHES],
        })

    def test_explicit_cloudflare_mode_passes_session_credentials(self):
        env = {"PAWN_ACTION_ASSETS_R2_AUTH_MODE": "cloudflare-token",
               "CLOUDFLARE_API_TOKEN": "fixture-token"}
        with patch.object(art, "temporary_credentials", return_value=("id", "key", "session")) as mint:
            self.assertEqual(art.s3_credentials(env, self.reader.account), ("id", "key", "session"))
            mint.assert_called_once_with("fixture-token", self.reader.account)

    def test_failed_mint_never_falls_back_to_other_credentials(self):
        env = {"PAWN_ACTION_ASSETS_R2_AUTH_MODE": "cloudflare-token",
               "CLOUDFLARE_API_TOKEN": "fixture-token",
               "PAWN_ACTION_ASSETS_R2_ACCESS_KEY_ID": "other-id",
               "PAWN_ACTION_ASSETS_R2_SECRET_ACCESS_KEY": "other-key"}
        with patch.object(art, "temporary_credentials",
                          side_effect=art.AdmissionError("Cloudflare R2 temporary credentials unavailable")):
            with self.assertRaisesRegex(art.AdmissionError, "^Cloudflare R2 temporary credentials unavailable$"):
                art.s3_credentials(env, self.reader.account)

    def test_dedicated_mode_requires_both_keys_and_rejects_unknown_mode(self):
        env = {"PAWN_ACTION_ASSETS_R2_ACCESS_KEY_ID": "id",
               "PAWN_ACTION_ASSETS_R2_SECRET_ACCESS_KEY": "key"}
        with patch.object(art, "temporary_credentials") as mint:
            self.assertEqual(art.s3_credentials(env, self.reader.account), ("id", "key", None))
            with self.assertRaises(art.AdmissionError):
                art.s3_credentials({"PAWN_ACTION_ASSETS_R2_ACCESS_KEY_ID": "id"}, self.reader.account)
            with self.assertRaises(art.AdmissionError):
                art.s3_credentials(dict(env, PAWN_ACTION_ASSETS_R2_AUTH_MODE="unknown"), self.reader.account)
            mint.assert_not_called()

    def test_invalid_provider_response_fails_closed(self):
        class Response(io.BytesIO):
            status = 200
        class Opener:
            def __init__(self, result):
                self.result = result
                self.count = 0
            def open(self, request, *, timeout):
                self.count += 1
                result = {"status": "active", "id": "b" * 32} if self.count == 1 else self.result
                return Response(json.dumps({"success": True, "result": result}).encode())
        for result in ({}, {"accessKeyId": "id", "secretAccessKey": "key"},
                       {"accessKeyId": "id", "secretAccessKey": "key", "sessionToken": "\n"}):
            with self.subTest(result=result), self.assertRaises(art.AdmissionError):
                art.temporary_credentials("fixture-token", self.reader.account, opener=Opener(result))

    def test_access_denied_is_not_missing_and_never_writes(self):
        class Denied(Exception):
            response = {"Error": {"Code": "AccessDenied"}}
        class Broken(Store):
            def get_object(self, **kwargs):
                raise Denied()
        broken = Broken()
        with self.assertRaisesRegex(art.AdmissionError, "R2 object permissions"):
            art.publish(self.reader, broken, self.pack, "pawn-action")
        self.assertEqual(broken.puts, [])

    def test_crouch_readback_exact_bytes_and_no_writes(self):
        pack = {w: b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" +
                   struct.pack(">II", 2048, 256) + b"\x08\x06\x00\x00\x00" +
                   w.encode() + b"0000" for w in art.CROUCH}
        pins = {w: (hashlib.sha256(data).hexdigest(), len(data)) for w, data in pack.items()}
        with patch.object(art, "CROUCH", pins):
            self.store.objects.update({art.crouch_key(w): data for w, data in pack.items()})
            report = art.verify_crouch(self.reader, self.store)
            self.assertEqual(len(report["assets"]), 4)
            self.assertEqual(report["writes"], 0)
            key = art.crouch_key("pistol")
            self.store.objects[key] = b"x" + pack["pistol"][1:]
            with self.assertRaisesRegex(art.AdmissionError, "bytes mismatch"):
                art.verify_crouch(self.reader, self.store)
            del self.store.objects[key]
            with self.assertRaisesRegex(art.AdmissionError, "missing: pistol"):
                art.verify_crouch(self.reader, self.store)
            self.assertEqual(self.store.puts, [])

    def test_crouch_mint_is_read_only_exact_keys(self):
        class Response(io.BytesIO):
            status = 200
        class Opener:
            def __init__(self):
                self.requests = []
            def open(self, request, *, timeout):
                self.requests.append(request)
                result = ({"status": "active", "id": "b" * 32}
                          if len(self.requests) == 1 else
                          {"accessKeyId": "id", "secretAccessKey": "key", "sessionToken": "session"})
                return Response(json.dumps({"success": True, "result": result}).encode())
        opener = Opener()
        art.temporary_credentials("fixture", self.reader.account, opener=opener, crouch_read_only=True)
        body = json.loads(opener.requests[-1].data)
        self.assertEqual(body["permission"], "object-read-only")
        self.assertEqual(body["objects"], [f"matthias/crouch-walk-v6/{w}.png" for w in art.CROUCH])
        with self.assertRaises(art.AdmissionError):
            art.crouch_key("../pistol")
        self.assertEqual(body["bucket"], "pawn-action")
