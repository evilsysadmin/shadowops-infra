"""Offline fail-closed tests for the separate Pawn Action art bucket."""
import hashlib
import io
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

    def test_unknown_destination_error_is_not_absence(self):
        class Broken(Store):
            def get_object(self, **kwargs):
                raise PermissionError("denied")
        broken = Broken()
        with self.assertRaises(art.AdmissionError):
            art.publish(self.reader, broken, self.pack, "pawn-action")
        self.assertEqual(broken.puts, [])

    def test_explicit_cloudflare_mode_reuses_verified_derivation(self):
        env = {"PAWN_ACTION_ASSETS_R2_AUTH_MODE": "cloudflare-token",
               "CLOUDFLARE_API_TOKEN": "fixture-token"}
        with patch.object(art, "derived_credentials", return_value=("fixture-id", "fixture-key")) as derive:
            self.assertEqual(art.s3_credentials(env), ("fixture-id", "fixture-key"))
            derive.assert_called_once_with("fixture-token")

    def test_failed_token_verification_never_falls_back_to_other_credentials(self):
        env = {"PAWN_ACTION_ASSETS_R2_AUTH_MODE": "cloudflare-token",
               "CLOUDFLARE_API_TOKEN": "fixture-token",
               "PAWN_ACTION_ASSETS_R2_ACCESS_KEY_ID": "other-id",
               "PAWN_ACTION_ASSETS_R2_SECRET_ACCESS_KEY": "other-key"}
        with patch.object(art, "derived_credentials",
                          side_effect=art.ReleaseAdmissionError("private diagnostic")):
            with self.assertRaisesRegex(art.AdmissionError, "^Cloudflare R2 token verification unavailable$"):
                art.s3_credentials(env)

    def test_dedicated_mode_requires_both_keys_and_rejects_unknown_mode(self):
        env = {"PAWN_ACTION_ASSETS_R2_ACCESS_KEY_ID": "id",
               "PAWN_ACTION_ASSETS_R2_SECRET_ACCESS_KEY": "key"}
        with patch.object(art, "derived_credentials") as derive:
            self.assertEqual(art.s3_credentials(env), ("id", "key"))
            with self.assertRaises(art.AdmissionError):
                art.s3_credentials({"PAWN_ACTION_ASSETS_R2_ACCESS_KEY_ID": "id"})
            with self.assertRaises(art.AdmissionError):
                art.s3_credentials(dict(env, PAWN_ACTION_ASSETS_R2_AUTH_MODE="unknown"))
            derive.assert_not_called()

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
