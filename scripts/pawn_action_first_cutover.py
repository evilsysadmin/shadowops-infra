#!/usr/bin/env python3
"""First protected cutover: verify exact private release, bind, then audit.

The operator workflow alone deploys the reviewed Worker with Wrangler.
No DNS writes, source execution, public assets or changes to Identity itself.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from cloudflare_control_plane import CloudflareReadClient
from pawn_action_private_r2_create import BucketCreator, BucketInventory
from pawn_action_private_r2_publish import (
    create_client, entries_for, require_receipt, private, verify_remote,
)
from pawn_action_source_admission import GithubReader, admit
from pawn_action_pages import HOST, PROJECT, inspect
from pawn_action_domain_reconcile import FIRST_ALIAS, FIRST_SHA, inventory as holding_inventory
from pawn_action_locked_pages_deploy import NoRedirect
from pawn_action_staging_surface import DENIED
import pawn_action_protected_pages as protected

ALIAS = PROJECT + ".pages.dev"
STATUS = "/_shadowops/status"
ASSETS = tuple(p for p in DENIED if p.startswith("/index.") and p != "/index.html")
SHA = re.compile(r"[a-f0-9]{40}\Z")


def require_release(candidate, sha, confirmation, env):
    manifest, entries = entries_for(candidate, sha)
    revision = manifest["release"]
    if confirmation != "pawn-action/releases/" + revision:
        raise protected.ActivationError("Exact immutable release confirmation required")
    require_receipt(manifest, admit(GithubReader(env.get("GH_TOKEN", "")), sha))
    creator = BucketCreator(env)
    bucket = BucketInventory(creator)
    private(bucket)
    client = create_client(env)
    for key, (_, metadata) in entries.items():
        verify_remote(client, key, metadata)
    private(bucket)
    return creator, bucket, revision


def activate(candidate, sha, confirmation, env, sdk):
    creator, bucket, revision = require_release(candidate, sha, confirmation, env)
    reader = CloudflareReadClient(env)
    proof = protected.vault_proof(sdk, env)
    return protected.bind(reader, bucket, creator, revision, proof)


def probe(host, path, method):
    req = urllib.request.Request("https://" + host + path, method=method,
        headers={"User-Agent": "ShadowOps-Healthcheck/1.0", "Accept": "*/*"})
    try:
        try:
            res = urllib.request.build_opener(NoRedirect()).open(req, timeout=10)
        except urllib.error.HTTPError as error:
            res = error
        with res:
            return res.status, {k.lower(): v for k, v in res.headers.items()}, res.read(65537)
    except OSError:
        raise protected.ActivationError("Public HTTPS probe unavailable") from None


def deployment_host(url):
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "https" or parsed.username or parsed.password or parsed.port
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment
            or not parsed.hostname or not re.fullmatch(r"[a-z0-9-]+\." + re.escape(ALIAS), parsed.hostname)):
        raise protected.ActivationError("Unexpected immutable Pages alias")
    return parsed.hostname


def audit(reader, sha, revision, *, request=probe):
    if not SHA.fullmatch(sha) or not protected.REVISION.fullmatch(revision):
        raise protected.ActivationError("Exact source and release required")
    state = inspect(reader)
    if state["dns"] != "owned" or state["custom_domain"] == "absent":
        raise protected.ActivationError("Canonical domain ownership not verified")
    _, project = reader.get(f"/accounts/{reader.account}/pages/projects/{PROJECT}")
    protected.verify_bindings(project, revision)
    latest = project.get("latest_deployment") or {}
    canonical = project.get("canonical_deployment") or {}
    meta = (canonical.get("deployment_trigger") or {}).get("metadata") or {}
    if (not canonical.get("id") or latest.get("id") != canonical["id"]
            or canonical.get("environment") != "production" or meta.get("commit_hash") != sha):
        raise protected.ActivationError("Exact canonical deployment not verified")
    hosts = {ALIAS, FIRST_ALIAS, deployment_host(canonical.get("url", ""))}
    checks = 0

    def check(host, path, method, expected, marker=None):
        nonlocal checks
        code, headers, body = request(host, path, method)
        if (code not in expected or "location" in headers or "set-cookie" in headers
                or "no-store" not in headers.get("cache-control", "").lower()
                or headers.get("x-content-type-options", "").lower() != "nosniff"
                or len(body) > 65536 or (marker is not None and marker not in body)):
            raise protected.ActivationError("Guest perimeter not verified: " + host + " " + path)
        checks += 1
        return body

    for host in sorted(hosts):
        for path in ("/", STATUS, *ASSETS, "/release.json", "/_worker.js"):
            for method in ("GET", "HEAD"):
                check(host, path, method, (404,))
    body = check(HOST, STATUS, "GET", (200,))
    status = json.loads(body)
    if status.get("application") != "pawn-action" or status.get("game_ready") is not False:
        raise protected.ActivationError("Unexpected protected Worker status")
    check(HOST, "/", "GET", (401,), b"Accede con ShadowOps ID")
    check(HOST, "/?shadowops=central", "GET", (401,), b"Accede con ShadowOps ID")
    check(HOST, "/_shadowops/session.js", "GET", (200,), b"/api/pawn-action/session")
    for path in ASSETS:
        for method in ("GET", "HEAD"):
            check(HOST, path, method, (401,))
    for path in ("/release.json", "/_worker.js", "/pawn-action/current.json", "/pawn-slug-godot/current.json"):
        check(HOST, path, "GET", (404,))
    return {"host": HOST, "release": revision, "sourceSha": sha,
            "guestChecks": checks, "authenticatedGameplay": "not-tested"}


def reconcile_plan(reader, sha, revision, *, holding=holding_inventory, verify=audit):
    """First cutover or exact verified no-op; never repair unknown deployment state."""
    if not SHA.fullmatch(sha) or not protected.REVISION.fullmatch(revision):
        raise protected.ActivationError("Exact source and release required")
    _, project = reader.get(f"/accounts/{reader.account}/pages/projects/{PROJECT}")
    canonical = project.get("canonical_deployment") or {}
    latest = project.get("latest_deployment") or {}
    meta = (canonical.get("deployment_trigger") or {}).get("metadata") or {}
    if (not canonical.get("id") or latest.get("id") != canonical["id"]
            or canonical.get("environment") != "production"):
        raise protected.ActivationError("Canonical deployment ambiguous")
    if meta.get("commit_hash") == sha:
        # A failed audit of an existing release is an incident, not permission
        # to redeploy or fall back to the holding-shell path.
        verify(reader, sha, revision)
        return {"action": "noop", "sourceSha": sha, "release": revision}
    if (meta.get("commit_hash") != FIRST_SHA
            or canonical.get("url") != "https://" + FIRST_ALIAS):
        raise protected.ActivationError("Unreviewed predecessor deployment")
    state, _, _, _ = holding(reader)
    if state.get("dns") != "owned" or state.get("custom_domain") == "absent":
        raise protected.ActivationError("Canonical domain ownership not verified")
    return {"action": "activate", "sourceSha": sha, "release": revision}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("bind", "audit", "reconcile-plan"))
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--confirm-release", required=True)
    parser.add_argument("--candidate", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "bind":
            import oci
            if args.candidate is None:
                raise protected.ActivationError("Exact local candidate required")
            result = activate(args.candidate, args.source_sha, args.confirm_release, os.environ, oci)
        else:
            revision = args.confirm_release.removeprefix("pawn-action/releases/")
            if args.confirm_release != "pawn-action/releases/" + revision:
                raise protected.ActivationError("Exact confirmation required")
            reader = CloudflareReadClient(os.environ)
            if args.action == "reconcile-plan":
                result = reconcile_plan(reader, args.source_sha, revision)
                print("PAWN_ACTION_CUTOVER_RECONCILE_PLAN " + json.dumps(result, sort_keys=True))
                return 0
            # Read-only retry allows propagation, never repeats a write.
            for attempt in range(6):
                try:
                    result = audit(reader, args.source_sha, revision)
                    break
                except (protected.ActivationError, ValueError, OSError):
                    if attempt == 5:
                        raise
                    time.sleep(10)
        print("PAWN_ACTION_CUTOVER_" + args.action.upper() + " " + json.dumps(result, sort_keys=True))
        return 0
    except Exception as exc:
        print("PAWN_ACTION_CUTOVER_BLOCKED " + (str(exc) if isinstance(exc, protected.ActivationError)
              else type(exc).__name__), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
