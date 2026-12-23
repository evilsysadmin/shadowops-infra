#!/usr/bin/env python3
"""Private R2 bucket custody for private-r2-godot-v1 staging projects.

inventory: GET-only, the exact bucket and both of its public-access surfaces.
create: at most one POST of the exact bucket name, then a mandatory fresh
privacy check. Never uploads objects, edits domains, deletes, retries a
mutation or adopts a foreign or public bucket. Pawn Action keeps its own
bucket scripts until it moves to the shared profile.
"""
import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

import project_onboarding as onboarding
from project_pages_provision import safe_provider_code

API = "https://api.cloudflare.com/client/v4"
PROFILE = "private-r2-godot-v1"
ACCOUNT = re.compile(r"[a-f0-9]{32}\Z")
BUCKET = re.compile(r"[a-z][a-z0-9-]{1,40}-staging-private\Z")
# Buckets with another owner or a public purpose; never a project's private bucket.
RESERVED = frozenset({"chess-studio-assets", "pawn-action-staging-private"})
NO_SUCH_BUCKET = 10006
TOKEN_ENV = "PAGES_PROVISION_TOKEN"


class BucketError(ValueError):
    pass


def target(project, root=onboarding.ROOT):
    """Derive the bucket and credential name from the reviewed descriptor only."""
    item = onboarding.catalog(root).get(project)
    if (item is None or project == "pawn-action"
            or item.get("release", {}).get("profile") != PROFILE):
        raise BucketError("No private R2 profile registered for this project")
    bucket = item["frontend"]["project"] + "-private"
    if not BUCKET.fullmatch(bucket) or bucket in RESERVED:
        raise BucketError("Private bucket identity outside the reviewed pattern")
    secret = "SHADOWOPS_" + project.upper().replace("-", "_") + "_PAGES_PROVISION_TOKEN"
    return {"project": project, "bucket": bucket, "secret": secret}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise BucketError("Unexpected Cloudflare redirect")


class Client:
    """Exact-bucket GETs and one creation POST, with the project provisioning token."""

    def __init__(self, env, bucket):
        self.account = env.get("CLOUDFLARE_ACCOUNT_ID", "").strip()
        self._token = env.get(TOKEN_ENV, "").strip()
        if not ACCOUNT.fullmatch(self.account):
            raise BucketError("Exact Cloudflare account identity required")
        if not self._token:
            raise BucketError("Project provisioning credential required")
        if not BUCKET.fullmatch(bucket) or bucket in RESERVED:
            raise BucketError("Private bucket identity outside the reviewed pattern")
        self.bucket = bucket
        self.collection = "/accounts/" + self.account + "/r2/buckets"
        self.root = self.collection + "/" + bucket
        self.created = False
        self._opener = urllib.request.build_opener(_NoRedirect())

    def _send(self, method, path, body=None):
        headers = {"Authorization": "Bearer " + self._token, "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(API + path, data=data, method=method, headers=headers)
        try:
            with self._opener.open(request, timeout=20) as response:
                return response.status, response.read(65537)
        except urllib.error.HTTPError as error:
            return error.code, error.read(65537)

    @staticmethod
    def _result(raw, what):
        if len(raw) > 65536:
            raise BucketError(what + " response exceeds safe limit")
        try:
            payload = json.loads(raw)
        except (ValueError, UnicodeError):
            raise BucketError(what + " returned invalid JSON") from None
        if not isinstance(payload, dict) or payload.get("success") is not True:
            raise BucketError(what + " did not confirm success")
        return payload.get("result")

    def get(self, path):
        """Return the result, or None only for Cloudflare's NoSuchBucket on the bucket."""
        if path not in (self.root, self.root + "/domains/managed", self.root + "/domains/custom"):
            raise BucketError("Forbidden R2 inventory target")
        try:
            status, raw = self._send("GET", path)
        except (OSError, ValueError):
            raise BucketError("R2 inventory unavailable") from None
        if status == 404 and path == self.root and safe_provider_code(raw) == str(NO_SUCH_BUCKET):
            return None
        if status != 200:
            code = safe_provider_code(raw)
            raise BucketError("R2 inventory rejected (HTTP " + str(status) + ")"
                              + (" API " + code if code else ""))
        return self._result(raw, "R2 inventory")

    def create(self):
        if self.created:
            raise BucketError("Only one creation request is allowed")
        self.created = True
        try:
            status, raw = self._send("POST", self.collection, {"name": self.bucket})
        except (OSError, ValueError):
            # A timeout is an UNKNOWN outcome: re-inventory, never retry blindly.
            raise BucketError("R2 creation outcome unknown; re-inventory before retry") from None
        if status != 200:
            code = safe_provider_code(raw)
            raise BucketError("R2 create rejected (HTTP " + str(status) + ")"
                              + (" API " + code if code else ""))
        result = self._result(raw, "R2 create")
        if not isinstance(result, dict) or result.get("name") != self.bucket:
            raise BucketError("R2 create response did not confirm the exact bucket")
        return result


def inspect(client):
    """Owned and private, or absent. Anything else is refused, never adopted."""
    bucket = client.get(client.root)
    if bucket is None:
        return {"bucket": "absent", "r2_dev": "unchecked", "custom_domains": "unchecked",
                "private": False}
    if not isinstance(bucket, dict) or bucket.get("name") != client.bucket:
        raise BucketError("R2 bucket foreign or with an incomplete identity")
    managed = client.get(client.root + "/domains/managed")
    if not isinstance(managed, dict) or managed.get("enabled") is not False:
        raise BucketError("r2.dev public access is enabled or unverified")
    custom = client.get(client.root + "/domains/custom")
    if not isinstance(custom, dict) or not isinstance(custom.get("domains"), list):
        raise BucketError("Custom domain inventory missing or incomplete")
    # Even a disabled custom domain is refused: privacy must not depend on it.
    if custom["domains"]:
        raise BucketError("Private R2 bucket must have no custom domains")
    return {"bucket": "owned", "r2_dev": "disabled", "custom_domains": "none", "private": True}


def create_once(client, confirm):
    if confirm != client.bucket:
        raise BucketError("Explicit exact private bucket confirmation required")
    before = inspect(client)
    if before["private"] is True:
        return {"bucket": client.bucket, "state": "already-private", "private": True, "writes": 0}
    if before["bucket"] != "absent":
        raise BucketError("Unexpected existing R2 bucket state; create refused")
    client.create()
    after = inspect(client)
    if after["bucket"] != "owned" or after["private"] is not True:
        raise BucketError("Bucket creation unverified or public; leave it empty and investigate")
    return {"bucket": client.bucket, "state": "created-private", "private": True, "writes": 1}


def main(argv=None, env=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("project")
    parser.add_argument("operation", choices=("plan", "inventory", "create"))
    parser.add_argument("--confirm-bucket", default="")
    parser.add_argument("--github-output")
    args = parser.parse_args(argv)
    env = os.environ if env is None else env
    try:
        spec = target(args.project)
        if args.operation == "plan":
            # Offline: names only, never a credential value.
            result = {**spec, "writes": 0, "requires_exact_confirmation": True}
            if args.github_output:
                with open(args.github_output, "a", encoding="utf-8") as output:
                    output.write("bucket=" + spec["bucket"] + "\nsecret=" + spec["secret"] + "\n")
        elif args.operation == "inventory":
            result = {"project": args.project, **inspect(Client(env, spec["bucket"])), "writes": 0}
        else:
            if args.confirm_bucket != spec["bucket"]:
                raise BucketError("Exact --confirm-bucket value required")
            result = {"project": args.project,
                      **create_once(Client(env, spec["bucket"]), args.confirm_bucket)}
    except (BucketError, onboarding.OnboardingError) as exc:
        print("PRIVATE_R2_BLOCKED: " + str(exc), file=sys.stderr, flush=True)
        return 1
    except Exception as exc:
        print("PRIVATE_R2_BLOCKED: " + type(exc).__name__, file=sys.stderr, flush=True)
        return 1
    print("PRIVATE_R2_" + args.operation.upper() + " " + json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
