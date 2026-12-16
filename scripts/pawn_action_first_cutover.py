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

from cloudflare_control_plane import CloudflareReadClient, InventoryError
from pawn_action_private_r2_create import BucketCreator, BucketInventory
from pawn_action_private_r2_publish import (
    create_client, entries_for, require_receipt, private, verify_remote,
)
from pawn_action_source_admission import GithubReader, NoGreenMain, admit
from pawn_action_pages import HOST, PROJECT, inspect
from pawn_action_domain_reconcile import FIRST_ALIAS, FIRST_SHA, inventory as holding_inventory
import pawn_action_bootstrap_evidence as bootstrap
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


def activate(candidate, sha, confirmation, env, sdk, *, previous_sha="", previous_revision=""):
    creator, bucket, revision = require_release(candidate, sha, confirmation, env)
    reader = CloudflareReadClient(env)
    proof = protected.vault_proof(sdk, env)
    if not previous_sha and not previous_revision:
        return protected.bind(reader, bucket, creator, revision, proof,
                              domain_inventory=lambda active: holding_gate(active, env))
    plan = update_plan(reader, sha, revision, previous_sha, previous_revision)
    path = f"/accounts/{reader.account}/pages/projects/{PROJECT}"
    def guard(project):
        previous_deployment(project, previous_sha, previous_revision,
                            expected_id=plan["previousDeploymentId"])
    def domain(active):
        return inspect(active), path, None, None
    return protected.bind(reader, bucket, creator, revision, proof,
                          domain_inventory=domain, previous_check=guard)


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


def deployment_hosts(reader, canonical_id):
    root = f"/accounts/{reader.account}/pages/projects/{PROJECT}/deployments"
    hosts, seen = set(), set()
    # Use the API's documented example page size, preserving the previous
    # 300-deployment safety bound and allowing one terminal empty page.
    for page in range(1, 32):
        try:
            code, rows = reader.get(root + f"?per_page=10&page={page}")
        except InventoryError as exc:
            raise protected.ActivationError("Pages deployment listing: " + failure_reason(exc)) from None
        if code != 200 or not isinstance(rows, list) or len(rows) > 10 or len(seen) + len(rows) > 300:
            raise protected.ActivationError("Pages deployment inventory unverified")
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"] or row["id"] in seen:
                raise protected.ActivationError("Pages deployment inventory ambiguous")
            seen.add(row["id"])
            hosts.add(deployment_host(row.get("url", "")))
        if len(rows) < 10:
            if canonical_id not in seen:
                raise protected.ActivationError("Canonical deployment absent from inventory")
            return hosts
    raise protected.ActivationError("Pages deployment inventory exceeds limit")


def audit(reader, sha, revision, *, request=probe):
    if not SHA.fullmatch(sha) or not protected.REVISION.fullmatch(revision):
        raise protected.ActivationError("Exact source and release required")
    try:
        state = inspect(reader)
    except InventoryError as exc:
        raise protected.ActivationError("Pages domain inventory: " + failure_reason(exc)) from None
    if state["dns"] != "owned" or state["custom_domain"] == "absent":
        raise protected.ActivationError("Canonical domain ownership not verified")
    try:
        _, project = reader.get(f"/accounts/{reader.account}/pages/projects/{PROJECT}")
    except InventoryError as exc:
        raise protected.ActivationError("Pages project readback: " + failure_reason(exc)) from None
    protected.verify_bindings(project, revision)
    latest = project.get("latest_deployment") or {}
    canonical = project.get("canonical_deployment") or {}
    meta = (canonical.get("deployment_trigger") or {}).get("metadata") or {}
    if (not canonical.get("id") or latest.get("id") != canonical["id"]
            or canonical.get("environment") != "production" or meta.get("commit_hash") != sha):
        raise protected.ActivationError("Exact canonical deployment not verified")
    hosts = {ALIAS, deployment_host(canonical.get("url", ""))} | deployment_hosts(reader, canonical["id"])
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
            "deploymentId": canonical["id"],
            "guestChecks": checks, "authenticatedGameplay": "not-tested"}


def holding_gate(reader, env, *, holding=holding_inventory, evidence=None):
    """Admit the historical shell or independently proved fresh bootstrap."""
    _, project = reader.get(f"/accounts/{reader.account}/pages/projects/{PROJECT}")
    if not isinstance(project, dict):
        raise protected.ActivationError("Holding Pages project unavailable")
    canonical = project.get("canonical_deployment") or {}
    meta = (canonical.get("deployment_trigger") or {}).get("metadata") or {}
    holding_sha = meta.get("commit_hash")
    if holding_sha == FIRST_SHA and canonical.get("url") == "https://" + FIRST_ALIAS:
        return holding(reader)
    if not isinstance(holding_sha, str) or not SHA.fullmatch(holding_sha):
        raise protected.ActivationError("Unreviewed predecessor deployment")
    try:
        if evidence is None:
            evidence = bootstrap.verify
        evidence(bootstrap.Reader(env.get("INFRA_ACTIONS_READ_TOKEN", "")), holding_sha)
        return holding(reader, fresh_sha=holding_sha)
    except (bootstrap.EvidenceError, ValueError):
        raise protected.ActivationError("Unverified fresh holding bootstrap") from None


def reconcile_plan(reader, sha, revision, *, holding=holding_inventory, verify=audit, env=None):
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
    state, _, _, _ = holding_gate(reader, env or {}, holding=holding)
    if state.get("dns") != "owned" or state.get("custom_domain") == "absent":
        raise protected.ActivationError("Canonical domain ownership not verified")
    return {"action": "activate", "sourceSha": sha, "release": revision}


def previous_deployment(project, sha, revision, *, expected_id=None):
    if not isinstance(project, dict) or project.get("name") != PROJECT:
        raise protected.ActivationError("Unexpected update predecessor project")
    canonical = project.get("canonical_deployment") or {}
    latest = project.get("latest_deployment") or {}
    meta = (canonical.get("deployment_trigger") or {}).get("metadata") or {}
    ident = canonical.get("id")
    if (not isinstance(ident, str) or not re.fullmatch(r"[a-zA-Z0-9-]{1,128}", ident)
            or latest.get("id") != ident or canonical.get("environment") != "production"
            or meta.get("commit_hash") != sha
            or (expected_id is not None and ident != expected_id)):
        raise protected.ActivationError("Exact update predecessor changed")
    protected.verify_bindings(project, revision)
    return ident


def update_plan(reader, sha, revision, previous_sha, previous_revision, *, verify=audit):
    """Admit an existing protected release, never adopt an unknown deployment."""
    if (not SHA.fullmatch(sha) or not protected.REVISION.fullmatch(revision)
            or not SHA.fullmatch(previous_sha) or not protected.REVISION.fullmatch(previous_revision)
            or sha == previous_sha or revision == previous_revision):
        raise protected.ActivationError("Exact distinct source and previous release required")
    evidence = verify(reader, previous_sha, previous_revision)
    _, project = reader.get(f"/accounts/{reader.account}/pages/projects/{PROJECT}")
    ident = previous_deployment(project, previous_sha, previous_revision,
                                expected_id=evidence["deploymentId"])
    return {"action": "update", "sourceSha": sha, "release": revision,
            "previousSourceSha": previous_sha, "previousRelease": previous_revision,
            "previousDeploymentId": ident}


def scheduled_candidate(reader, source, *, admit_source=admit):
    """Read-only discovery, not deployment authority. No first activation.

    Skip unchanged canonical metadata before checking expiring source artifacts.
    A new source must pass the same exact-main admission as manual release.
    """
    main = source.get("/repos/evilsysadmin/pawn-action/commits/main")
    sha = main.get("sha") if isinstance(main, dict) else None
    if not isinstance(sha, str) or not SHA.fullmatch(sha):
        raise protected.ActivationError("Current source main unavailable")
    _, project = reader.get(f"/accounts/{reader.account}/pages/projects/{PROJECT}")
    try:
        previous_sha = project["canonical_deployment"]["deployment_trigger"]["metadata"]["commit_hash"]
        previous_revision = project["deployment_configs"]["production"]["env_vars"][protected.REVISION_KEY]["value"]
    except (KeyError, TypeError):
        raise protected.ActivationError("Scheduled release requires existing protected predecessor") from None
    if (not isinstance(previous_sha, str) or not SHA.fullmatch(previous_sha)
            or not isinstance(previous_revision, str) or not protected.REVISION.fullmatch(previous_revision)):
        raise protected.ActivationError("Protected predecessor malformed")
    previous_deployment(project, previous_sha, previous_revision)
    if sha == previous_sha:
        return {"action": "noop", "sourceSha": sha}
    try:
        admit_source(source, sha)
    except NoGreenMain:
        return {"action": "wait", "sourceSha": sha}
    return {"action": "release", "sourceSha": sha}


def release_plan(reader, sha, revision, *, verify=audit):
    """Only advance an already-audited protected Pawn release; never bootstrap."""
    if not SHA.fullmatch(sha) or not protected.REVISION.fullmatch(revision):
        raise protected.ActivationError("Exact source and release required")
    _, project = reader.get(f"/accounts/{reader.account}/pages/projects/{PROJECT}")
    if not isinstance(project, dict):
        raise protected.ActivationError("Protected predecessor unavailable")
    try:
        canonical = project["canonical_deployment"]
        previous_sha = canonical["deployment_trigger"]["metadata"]["commit_hash"]
        previous_revision = project["deployment_configs"]["production"]["env_vars"][protected.REVISION_KEY]["value"]
    except (KeyError, TypeError):
        raise protected.ActivationError("Protected predecessor unavailable") from None
    if not isinstance(previous_sha, str) or not SHA.fullmatch(previous_sha) or not isinstance(previous_revision, str) or not protected.REVISION.fullmatch(previous_revision):
        raise protected.ActivationError("Protected predecessor malformed")
    if previous_sha == sha:
        if previous_revision != revision:
            raise protected.ActivationError("Current release identity differs")
        evidence = verify(reader, sha, revision)
        previous_deployment(project, sha, revision, expected_id=evidence["deploymentId"])
        return {"action": "noop", "sourceSha": sha, "release": revision}
    return update_plan(reader, sha, revision, previous_sha, previous_revision, verify=verify)


def guard_refresh_audit(reader, sha, revision, evidence, *, expect="", replace_id=""):
    """Read back canonical state after guest probes; never authorize blind refresh."""
    if bool(expect) == bool(replace_id) or not re.fullmatch(r"[a-zA-Z0-9-]{1,128}", expect or replace_id):
        raise protected.ActivationError("Exact refresh deployment fence required")
    _, project = reader.get(f"/accounts/{reader.account}/pages/projects/{PROJECT}")
    ident = previous_deployment(project, sha, revision, expected_id=evidence["deploymentId"])
    if (expect and ident != expect) or (replace_id and ident == replace_id):
        raise protected.ActivationError("Worker refresh deployment fence not verified")
    return evidence


def audit_with_retry(reader, sha, revision, *, sleep=time.sleep):
    # All attempts are read-only, including provider inventory failures.
    for attempt in range(6):
        try:
            return audit(reader, sha, revision)
        except (protected.ActivationError, InventoryError, ValueError, OSError):
            if attempt == 5:
                raise
            sleep(10)


def failure_reason(exc):
    if isinstance(exc, protected.ActivationError):
        return str(exc)
    if isinstance(exc, InventoryError):
        # Only known constant messages from the Pawn domain inventory or the
        # shared read client. Never disclose unexpected exception arguments.
        message = str(exc)
        safe = {
            "ShadowOps Cloudflare read credentials are not configured",
            "Cloudflare account identity malformed",
            "Unsafe Cloudflare path",
            "Cloudflare did not return JSON",
            "Cloudflare API did not confirm success",
            "Pawn Action Pages project has an unexpected assigned hostname",
            "Unexpected Pawn Action staging host or Cloudflare zone",
            "Pawn Action zone lookup is incomplete",
            "Pawn Action zone must have exactly one known owner",
            "Pawn Action Pages project read failed",
            "Foreign Pages project under Pawn Action staging name",
            "Pawn Action Pages project has an unexpected source or branch",
            "Pawn Action Pages project contains foreign custom domains",
            "Pawn Action Pages custom domain is foreign or unhealthy",
            "Pawn Action Pages domain lookup failed",
            "Pawn Action DNS response is incomplete or malformed",
            "Ambiguous Pawn Action staging DNS ownership",
            "Pawn Action DNS exists without its verified Pages project/domain",
            "Foreign Pawn Action staging DNS record; refusing adoption",
        }
        if message in safe or re.fullmatch(r"Cloudflare read-only request failed \(HTTP [1-5][0-9]{2}\)", message):
            return "InventoryError: " + message
    return type(exc).__name__


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("bind", "audit", "reconcile-plan", "update-plan", "release-plan"))
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--confirm-release", required=True)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--previous-sha", default="")
    parser.add_argument("--previous-release", default="")
    fence = parser.add_mutually_exclusive_group()
    fence.add_argument("--expect-deployment-id", default="")
    fence.add_argument("--replaced-deployment-id", default="")
    args = parser.parse_args()
    try:
        if (args.expect_deployment_id or args.replaced_deployment_id) and args.action != "audit":
            raise protected.ActivationError("Deployment fences accepted only for audit")
        if (args.expect_deployment_id or args.replaced_deployment_id) and not re.fullmatch(
                r"[a-zA-Z0-9-]{1,128}", args.expect_deployment_id or args.replaced_deployment_id):
            raise protected.ActivationError("Invalid deployment fence")
        if bool(args.previous_sha) != bool(args.previous_release):
            raise protected.ActivationError("Both previous release fields are required")
        if (args.previous_sha and args.action not in ("bind", "update-plan")
                or args.action == "update-plan" and not args.previous_sha):
            raise protected.ActivationError("Unexpected update predecessor fields")
        if args.action == "bind":
            import oci
            if args.candidate is None:
                raise protected.ActivationError("Exact local candidate required")
            result = activate(args.candidate, args.source_sha, args.confirm_release, os.environ, oci,
                              previous_sha=args.previous_sha, previous_revision=args.previous_release)
        else:
            revision = args.confirm_release.removeprefix("pawn-action/releases/")
            if args.confirm_release != "pawn-action/releases/" + revision:
                raise protected.ActivationError("Exact confirmation required")
            reader = CloudflareReadClient(os.environ)
            if args.action in ("reconcile-plan", "update-plan", "release-plan"):
                if args.action == "update-plan":
                    result = update_plan(reader, args.source_sha, revision,
                                         args.previous_sha, args.previous_release)
                elif args.action == "release-plan":
                    result = release_plan(reader, args.source_sha, revision)
                else:
                    result = reconcile_plan(reader, args.source_sha, revision, env=os.environ)
                print("PAWN_ACTION_CUTOVER_RECONCILE_PLAN " + json.dumps(result, sort_keys=True))
                return 0
            result = audit_with_retry(reader, args.source_sha, revision)
            if args.expect_deployment_id or args.replaced_deployment_id:
                result = guard_refresh_audit(reader, args.source_sha, revision, result,
                                             expect=args.expect_deployment_id,
                                             replace_id=args.replaced_deployment_id)
        print("PAWN_ACTION_CUTOVER_" + args.action.upper() + " " + json.dumps(result, sort_keys=True))
        return 0
    except Exception as exc:
        print("PAWN_ACTION_CUTOVER_BLOCKED " + failure_reason(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
