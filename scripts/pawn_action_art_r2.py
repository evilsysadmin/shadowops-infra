#!/usr/bin/env python3
"""Copy four admitted public Matthias atlases to the owner's private art bucket.

This does not publish executable releases, configure domains, delete shared
objects or activate any runtime URL. All destinations are fixed and immutable.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import struct
import sys
import urllib.request

from cloudflare_control_plane import CloudflareReadClient, InventoryError
from pawn_action_private_r2 import ACCOUNT, read_r2
from pawn_action_locked_pages_deploy import NoRedirect

BUCKET = "pawn-action"
SOURCE = "https://assets.chess-studio.shadowops.dpdns.org/pawn-slug-godot/releases/f9134382bb1adb60/pawn_slug_godot_atlases_v2/"
HASHES = {
    "pistol": "f07fa7f1493e27ebbe7d5734e9389e08e69d911ff53a5365048dc15cfd44bfbf",
    "machinegun": "cd3dcb3bde1dba13e5251873ab7dc28054d24671f0fcf5a1952f3c27f9733cbb",
    "shotgun": "58e32c39e21a1aab121eb7cfe59ddb146de1f61416db63a4191ac7adedcbcf65",
    "panzerfaust": "26823f87f27ea4fa60fe4173137e9135215c37dc3bf955ab0cd0ffbb192f7c90",
}
MAX_BYTES = 16 * 1024 * 1024
MIME = "image/png"
OUTPUT = Path("pawn-action-art-candidate.json")


class AdmissionError(RuntimeError):
    pass


def require_private(reader):
    account = getattr(reader, "account", "")
    if not isinstance(account, str) or not ACCOUNT.fullmatch(account):
        raise AdmissionError("Exact Cloudflare account required")
    root = f"/accounts/{account}/r2/buckets/{BUCKET}"
    status, obj = read_r2(reader, root, "art bucket", allow_missing=True)
    if status != 200 or not isinstance(obj, dict) or obj.get("name") != BUCKET:
        raise AdmissionError("Owner-provisioned pawn-action bucket not verified")
    status, managed = read_r2(reader, root + "/domains/managed", "art managed-domain")
    if status != 200 or not isinstance(managed, dict) or managed.get("enabled") is not False:
        raise AdmissionError("Art bucket r2.dev exposure enabled or unverified")
    status, custom = read_r2(reader, root + "/domains/custom", "art custom-domains")
    if status != 200 or not isinstance(custom, dict) or custom.get("domains") != []:
        raise AdmissionError("Art bucket must have no custom-domain associations")


def source_url(weapon):
    if weapon not in HASHES:
        raise AdmissionError("Unknown weapon")
    return SOURCE + f"matthias_{weapon}_godot_strict_8x11_256_v6.png"


def object_key(weapon):
    return f"matthias/strict-v6-polished/{weapon}/{HASHES[weapon]}.png"


def verify_png(data, weapon):
    if (not isinstance(data, bytes) or len(data) < 33 or len(data) > MAX_BYTES
            or data[:16] != b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
            or struct.unpack(">II", data[16:24]) != (2048, 2816)
            or hashlib.sha256(data).hexdigest() != HASHES[weapon]):
        raise AdmissionError("Pinned atlas bytes, dimensions or digest differ: " + weapon)


def fetch_source(weapon):
    request = urllib.request.Request(source_url(weapon),
                                     headers={"User-Agent": "ShadowOps-AssetAdmission/1.0"})
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=30) as response:
            if response.status != 200:
                raise AdmissionError("Unexpected source response")
            return response.read(MAX_BYTES + 1)
    except OSError:
        raise AdmissionError("Pinned legacy source unavailable: " + weapon) from None


def prepare(fetch=fetch_source):
    pack = {}
    for weapon in HASHES:
        data = fetch(weapon)
        verify_png(data, weapon)
        pack[weapon] = data
    return pack


def existing_matches(client, weapon, expected, *, allow_missing=False):
    key = object_key(weapon)
    try:
        result = client.get_object(Bucket=BUCKET, Key=key)
    except Exception as exc:
        response = getattr(exc, "response", {})
        code = str(response.get("Error", {}).get("Code", "")) if isinstance(response, dict) else ""
        if allow_missing and code in ("NoSuchKey", "404", "NotFound"):
            return False
        if code in ("AccessDenied", "403", "InvalidAccessKeyId", "SignatureDoesNotMatch"):
            raise AdmissionError("S3 access to pawn-action denied; check existing token's R2 object permissions") from None
        raise AdmissionError("Destination readback unavailable: " + weapon) from None
    body = result.get("Body")
    if body is None or not hasattr(body, "read"):
        raise AdmissionError("Destination body missing")
    try:
        if result.get("ContentLength") != len(expected) or result.get("ContentType") != MIME:
            raise AdmissionError("Destination metadata mismatch: " + weapon)
        data = body.read(len(expected) + 1)
        if data != expected:
            raise AdmissionError("Destination byte mismatch: " + weapon)
        verify_png(data, weapon)
    finally:
        body.close()
    return True


def publish(reader, client, pack, confirmation):
    if confirmation != BUCKET or set(pack) != set(HASHES):
        raise AdmissionError("Exact art bucket confirmation and complete bank required")
    for weapon, data in pack.items():
        verify_png(data, weapon)
    require_private(reader)
    # Reject every existing mismatch before the first write.
    missing = [w for w, data in pack.items()
               if not existing_matches(client, w, data, allow_missing=True)]
    for weapon in missing:
        try:
            client.put_object(Bucket=BUCKET, Key=object_key(weapon), Body=pack[weapon],
                              ContentType=MIME, CacheControl="public, max-age=31536000, immutable",
                              IfNoneMatch="*")
        except Exception as exc:
            response = getattr(exc, "response", {})
            code = str(response.get("Error", {}).get("Code", "")) if isinstance(response, dict) else ""
            if code in ("AccessDenied", "403"):
                raise AdmissionError("S3 object write denied for pawn-action; check token's R2 write permissions") from None
            raise AdmissionError("Conditional create outcome uncertain; re-inventory before retry") from None
        existing_matches(client, weapon, pack[weapon])
    require_private(reader)
    for weapon, data in pack.items():
        existing_matches(client, weapon, data)
    return {
        "schema": 1, "bucket": BUCKET, "generation": "strict-v6-polished",
        "status": "verified-copy-not-activated", "created": len(missing),
        "assets": {
            f"matthias.{weapon}.full": {
                "key": object_key(weapon), "sha256": HASHES[weapon],
                "bytes": len(data), "mime": MIME, "source": source_url(weapon),
                "cell": [256, 256], "grid": [8, 11],
            } for weapon, data in pack.items()
        },
    }


def cf_result(opener, request, label):
    # No redirects or raw provider response/error text in logs.
    try:
        with opener.open(request, timeout=20) as response:
            if response.status != 200:
                raise ValueError("Unexpected status")
            raw = response.read(32769)
            if len(raw) > 32768:
                raise ValueError("Oversized response")
            payload = json.loads(raw)
        if not isinstance(payload, dict) or payload.get("success") is not True:
            raise ValueError("Unsuccessful response")
        result = payload.get("result")
        if not isinstance(result, dict):
            raise ValueError("Missing result")
        return result
    except (OSError, ValueError, UnicodeError):
        raise AdmissionError("Cloudflare " + label + " unavailable") from None


def temporary_credentials(token, account, *, opener=None):
    """Ask R2 for short-lived credentials scoped to the four exact object keys.

    https://developers.cloudflare.com/r2/api/s3/temporary-credentials/
    The provider derives/signs credentials; we never hash the parent token.
    """
    if not isinstance(account, str) or not ACCOUNT.fullmatch(account):
        raise AdmissionError("Exact Cloudflare account required")
    if not isinstance(token, str) or not token or len(token) > 1024:
        raise AdmissionError("Cloudflare R2 token required")
    client = opener or urllib.request.build_opener(NoRedirect())
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
    root = "https://api.cloudflare.com/client/v4"
    verified = cf_result(client, urllib.request.Request(
        root + "/user/tokens/verify", headers=headers), "R2 token verification")
    parent = verified.get("id")
    if verified.get("status") != "active" or not isinstance(parent, str) or not re.fullmatch(r"[a-f0-9]{32}", parent):
        raise AdmissionError("Cloudflare R2 token verification unavailable")
    body = json.dumps({
        "bucket": BUCKET, "parentAccessKeyId": parent,
        "ttlSeconds": 900, "permission": "object-read-write",
        "objects": [object_key(weapon) for weapon in HASHES],
    }).encode("utf-8")
    result = cf_result(client, urllib.request.Request(
        root + f"/accounts/{account}/r2/temp-access-credentials",
        data=body, method="POST",
        headers={**headers, "Content-Type": "application/json"}),
        "R2 temporary credentials")
    values = tuple(result.get(k) for k in ("accessKeyId", "secretAccessKey", "sessionToken"))
    if any(not isinstance(value, str) or not value or len(value) > 16384
           or any(ord(char) < 33 or ord(char) > 126 for char in value) for value in values):
        raise AdmissionError("Cloudflare R2 temporary credential response invalid")
    return values


def s3_credentials(environ, account):
    mode = environ.get("PAWN_ACTION_ASSETS_R2_AUTH_MODE", "dedicated-s3")
    if mode == "cloudflare-token":
        return temporary_credentials(environ.get("CLOUDFLARE_API_TOKEN", ""), account)
    if mode != "dedicated-s3":
        raise AdmissionError("Unknown art R2 credential mode")
    key = environ.get("PAWN_ACTION_ASSETS_R2_ACCESS_KEY_ID", "")
    secret = environ.get("PAWN_ACTION_ASSETS_R2_SECRET_ACCESS_KEY", "")
    if not key or not secret:
        raise AdmissionError("Dedicated pawn-action art bucket S3 credentials required")
    return key, secret, None


def s3_client(environ, reader):
    import boto3
    from botocore.config import Config
    if not ACCOUNT.fullmatch(getattr(reader, "account", "")):
        raise AdmissionError("Exact Cloudflare account required")
    key, secret, session = s3_credentials(environ, reader.account)
    return boto3.client("s3", endpoint_url=f"https://{reader.account}.r2.cloudflarestorage.com",
                        region_name="auto", aws_access_key_id=key, aws_secret_access_key=secret,
                        aws_session_token=session,
                        config=Config(retries={"mode": "standard", "total_max_attempts": 1}))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("plan", "inventory", "publish"))
    parser.add_argument("--confirm-bucket", default="")
    args = parser.parse_args()
    try:
        if args.action == "plan":
            pack = prepare()
            result = {"bucket": BUCKET, "objects": len(pack),
                      "bytes": sum(map(len, pack.values())), "writes": 0}
        else:
            reader = CloudflareReadClient(os.environ)
            require_private(reader)
            if args.action == "inventory":
                result = {"bucket": BUCKET, "private": True, "writes": 0}
            else:
                if args.confirm_bucket != BUCKET:
                    raise AdmissionError("Exact --confirm-bucket pawn-action required")
                pack = prepare()
                result = publish(reader, s3_client(os.environ, reader), pack, args.confirm_bucket)
                OUTPUT.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print("PAWN_ACTION_ART_R2 " + json.dumps(result, sort_keys=True))
    except (AdmissionError, InventoryError) as exc:
        print("PAWN_ACTION_ART_R2_BLOCKED " + str(exc), file=sys.stderr)
        return 1
    except Exception as exc:
        print("PAWN_ACTION_ART_R2_BLOCKED " + type(exc).__name__, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
