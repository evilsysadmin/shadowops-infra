#!/usr/bin/env python3
"""Manual, create-once Pawn Action private R2 bucket provisioner.

Only one possible Cloudflare write: POST the exact new bucket name.
Never adopt a public/foreign bucket, modify domains, upload objects,
change Pages/DNS, or touch the shared Chess Studio asset bucket.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Mapping

from cloudflare_control_plane import API, CloudflareReadClient, InventoryError
from pawn_action_private_r2 import BUCKET, ACCOUNT, inspect
from pawn_action_locked_pages_deploy import NoRedirect
from pawn_action_domain_reconcile import safe_write_error

WRITE_TOKEN = "PAWN_ACTION_PAGES_PROVISION_TOKEN"


class ProvisionError(Exception):
    pass


class BucketCreator:
    """Separate capability: only permitted to CREATE the dedicated bucket."""
    def __init__(self, env: Mapping[str, str]):
        self.account = env.get("CLOUDFLARE_ACCOUNT_ID", "").strip()
        self.token = env.get(WRITE_TOKEN, "").strip()
        read_token = env.get("CLOUDFLARE_API_TOKEN", "").strip()
        if not ACCOUNT.fullmatch(self.account):
            raise ProvisionError("Exact Cloudflare account identity required")
        if not self.token or not read_token or self.token == read_token:
            raise ProvisionError("Independent write and read-only R2 tokens required")

    def create_bucket(self) -> dict:
        data = json.dumps({"name": BUCKET}, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(
            f"{API}/accounts/{self.account}/r2/buckets", data=data,
            method="POST", headers={
                "Authorization": "Bearer " + self.token,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as response:
                if response.status != 200:
                    raise ProvisionError("R2 create response status unverified")
                body = response.read(32769)
        except urllib.error.HTTPError as exc:
            raise ProvisionError("R2 create rejected (HTTP " + str(exc.code) + ")") from None
        except ProvisionError:
            raise
        except Exception:
            # A timeout is an UNKNOWN outcome: operator must re-inventory
            # rather than automatically retrying a potentially successful POST.
            raise ProvisionError("R2 creation outcome unknown; re-inventory before retry") from None
        if len(body) > 32768:
            raise ProvisionError("R2 create response exceeds safe limit")
        try:
            result = json.loads(body)
        except (ValueError, UnicodeError):
            raise ProvisionError("R2 create response is invalid JSON") from None
        if (not isinstance(result, dict) or result.get("success") is not True
                or not isinstance(result.get("result"), dict)
                or result["result"].get("name") != BUCKET):
            raise ProvisionError("R2 create response did not confirm exact bucket")
        return result["result"]


def diagnostic_probe(token, path, operation):
    """Fixed GET probes; never print response bodies, resource IDs or tokens."""
    req = urllib.request.Request(API + path, method="GET", headers={
        "Authorization": "Bearer " + token, "Accept": "application/json",
    })
    try:
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=10) as response:
            status = response.status
            raw = response.read(32769)
        payload = json.loads(raw) if len(raw) <= 32768 else None
        return {"http": status, "apiSuccess": isinstance(payload, dict)
                and payload.get("success") is True}
    except urllib.error.HTTPError as error:
        # The existing sanitizer keeps only fixed operation, numeric codes and flags.
        return {"error": safe_write_error(operation, error).replace(
            "Cloudflare write rejected ", "", 1)}
    except (ValueError, OSError):
        return {"error": "response_unverified"}


def diagnose(env):
    writer = BucketCreator(env)
    reader = CloudflareReadClient(env)
    if reader.account != writer.account:
        raise ProvisionError("Cloudflare reader/writer accounts must match exactly")
    root = f"/accounts/{reader.account}/r2/buckets"
    bucket = root + "/" + BUCKET
    listing = root + "?" + urllib.parse.urlencode({"name_contains": BUCKET, "per_page": 10})
    for role, token in (("inventory", reader.token), ("provision", writer.token)):
        for operation, path in (("list", listing), ("bucket", bucket)):
            result = diagnostic_probe(token, path, operation)
            print("PAWN_ACTION_R2_DIAGNOSTIC " + json.dumps(
                {"credential": role, "operation": operation, **result}, sort_keys=True), flush=True)
            if operation == "bucket" and result.get("apiSuccess") is True:
                for suffix in ("managed", "custom"):
                    privacy = diagnostic_probe(token, bucket + "/domains/" + suffix, suffix)
                    print("PAWN_ACTION_R2_DIAGNOSTIC " + json.dumps(
                        {"credential": role, "operation": suffix, **privacy}, sort_keys=True), flush=True)


def create_once(reader, creator, confirm: str) -> dict[str, str]:
    """One POST at most, then a mandatory fresh privacy check; no rollback delete."""
    if confirm != BUCKET:
        raise ProvisionError("Explicit exact private bucket confirmation required")
    if (not ACCOUNT.fullmatch(getattr(reader, "account", ""))
            or getattr(creator, "account", None) != reader.account):
        raise ProvisionError("Cloudflare reader/writer accounts must match exactly")

    try:
        before = inspect(reader)
    except InventoryError as exc:
        raise InventoryError("precreate inventory: " + str(exc)) from None
    if before["private"] is True:
        # Idempotent without writes, but no guarantee that this was created
        # by this script. An operator still reviews custody separately.
        return {"bucket": BUCKET, "state": "already_private", "private": "true"}
    if before["bucket"] != "absent":
        raise ProvisionError("Unexpected existing R2 bucket state; create refused")

    # No retry on conflict, timeout, malformed response or failed post-check.
    creator.create_bucket()
    try:
        after = inspect(reader)
    except InventoryError as exc:
        raise InventoryError("postcreate privacy: " + str(exc)) from None
    if after["bucket"] != "owned" or after["private"] is not True:
        raise ProvisionError(
            "Bucket creation unverified or public; leave empty and investigate manually"
        )
    return {"bucket": BUCKET, "state": "created_private", "private": "true"}


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    args = argparse.ArgumentParser()
    args.add_argument("action", choices=("plan", "create", "diagnose"))
    args.add_argument("--confirm-bucket", default="")
    parsed = args.parse_args(argv)
    env = os.environ if env is None else env
    if parsed.action == "plan":
        print("PAWN_ACTION_R2_CREATE_PLAN " + json.dumps({
            "bucket": BUCKET, "writes": 0, "requiresExplicitConfirmation": True,
            "privateBucketOnly": True,
        }, sort_keys=True))
        return 0
    try:
        if parsed.action == "diagnose":
            diagnose(env)
            return 0
        if parsed.confirm_bucket != BUCKET:
            raise ProvisionError("Exact --confirm-bucket value required")
        # Validate separate read and write credentials BEFORE Cloudflare I/O.
        writer = BucketCreator(env)
        reader = CloudflareReadClient(env)
        outcome = create_once(reader, writer, parsed.confirm_bucket)
    except (ProvisionError, InventoryError) as exc:
        print("PAWN_ACTION_R2_CREATE_BLOCKED: " + str(exc), file=sys.stderr, flush=True)
        return 1
    except Exception:
        print("PAWN_ACTION_R2_CREATE_BLOCKED: unexpected error", file=sys.stderr)
        return 1
    print("PAWN_ACTION_R2_CREATE_VERIFIED " + json.dumps(outcome, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
