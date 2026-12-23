#!/usr/bin/env python3
"""Attach only Pawn Action's canonical staging hostname to its locked Pages shell."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.parse
import urllib.request

from cloudflare_control_plane import API, CloudflareReadClient, InventoryError
from pawn_action_pages import HOST, PROJECT, ZONE, inspect, pages_target
from pawn_action_locked_pages_deploy import PATHS, probe_alias, NoRedirect
from pawn_action_staging_surface import inspect as verify_surface

FIRST_SHA = "4932e3a38f580991175e9bf69988a9c899beec31"
FIRST_ALIAS = "d9ab658d.pawn-action-staging.pages.dev"
HEX = re.compile(r"[a-f0-9]{32}\Z")


class DomainError(ValueError):
    pass


def inventory(reader, probe=probe_alias, *, fresh_sha=None):
    state = inspect(reader)
    if state["pages"] != "owned":
        raise DomainError("Dedicated Pages project missing")
    root = f"/accounts/{reader.account}/pages/projects/{PROJECT}"
    _, project = reader.get(root)
    target = pages_target(project)
    if target != PROJECT + ".pages.dev":
        raise DomainError("Unexpected project alias")
    _, rows = reader.get(root + "/deployments?per_page=2&page=1")
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise DomainError("Require exactly one first holding deployment")
    deployment = rows[0]
    ident = deployment.get("id")
    trigger = deployment.get("deployment_trigger") or {}
    meta = trigger.get("metadata") or {}
    expected_sha = FIRST_SHA if fresh_sha is None else fresh_sha
    url = deployment.get("url")
    expected_url = (url == "https://" + FIRST_ALIAS if fresh_sha is None else
                    isinstance(url, str) and re.fullmatch(
                        r"https://[a-f0-9]{8}\.pawn-action-staging\.pages\.dev", url) is not None)
    if (not isinstance(expected_sha, str) or not re.fullmatch(r"[a-f0-9]{40}", expected_sha)
            or not isinstance(ident, str) or not ident
            or deployment.get("environment") != "production"
            or meta.get("commit_hash") != expected_sha or not expected_url):
        raise DomainError("Unexpected first deployment identity")
    if fresh_sha is not None and (trigger.get("type") != "ad_hoc"
                                  or meta.get("branch") != "main"
                                  or meta.get("commit_dirty") is not False
                                  or deployment.get("is_skipped") is not False
                                  or (deployment.get("latest_stage") or {}).get("status") != "success"):
        raise DomainError("Fresh holding deployment metadata unverified")
    for key in ("latest_deployment", "canonical_deployment"):
        if (project.get(key) or {}).get("id") != ident:
            raise DomainError("Deployment identity mismatch")
    # The existing probe strictly admits only project aliases. The immutable
    # deployment is independently tied to the sole canonical deployment above.
    for path in PATHS:
        for method in ("GET", "HEAD"):
            probe(target, path, method)
    _, zones = reader.get("/zones?" + urllib.parse.urlencode(
        {"name": ZONE, "account.id": reader.account}))
    if not isinstance(zones, list) or len(zones) != 1:
        raise DomainError("Ambiguous zone")
    zone = zones[0]
    if zone.get("name") != ZONE or not HEX.fullmatch(str(zone.get("id", ""))):
        raise DomainError("Unexpected zone identity")
    return state, root, zone["id"], target


def safe_write_error(kind, error):
    """Report only bounded numeric provider codes, never raw messages or bodies."""
    fields = [f"operation={kind}", f"http={error.code}"]
    headers = error.headers
    if headers is not None:
        fields.append("cf_ray_present=" + str(bool(headers.get("CF-Ray"))).lower())
        fields.append("challenge=" + str(headers.get("CF-Mitigated", "").lower() == "challenge").lower())
    try:
        raw = error.read(16385)
        if len(raw) <= 16384:
            payload = json.loads(raw)
            errors = payload.get("errors", []) if isinstance(payload, dict) else []
            codes = []
            if isinstance(errors, list):
                for entry in errors[:5]:
                    code = entry.get("code") if isinstance(entry, dict) else None
                    if type(code) is int and 0 <= code <= 9999999:
                        codes.append(str(code))
            if codes:
                fields.append("api_codes=" + ",".join(codes))
    except (ValueError, UnicodeError, OSError):
        pass
    return "Cloudflare write rejected " + " ".join(fields)


class Writer:
    def __init__(self, env):
        self.account = env.get("CLOUDFLARE_ACCOUNT_ID", "")
        self.read = env.get("CLOUDFLARE_API_TOKEN", "")
        self.pages = env.get("PAWN_ACTION_PAGES_PROVISION_TOKEN", "")
        if not HEX.fullmatch(self.account) or not self.read:
            raise DomainError("Exact account and inventory credentials required")

    def create(self, kind, zone, target):
        if not HEX.fullmatch(zone) or target != PROJECT + ".pages.dev":
            raise DomainError("Invalid write target")
        if kind == "domain":
            path = f"/accounts/{self.account}/pages/projects/{PROJECT}/domains"
            body, token = {"name": HOST}, self.pages
        elif kind == "dns":
            path = f"/zones/{zone}/dns_records"
            body, token = {"type": "CNAME", "name": HOST, "content": target,
                           "proxied": True, "ttl": 1}, self.pages
        else:
            raise DomainError("Forbidden mutation")
        if not token or token == self.read:
            raise DomainError("Missing distinct write credential for " + kind)
        req = urllib.request.Request(API + path, method="POST",
            data=json.dumps(body).encode(), headers={"Authorization": "Bearer " + token,
            "Content-Type": "application/json", "Accept": "application/json"})
        try:
            with urllib.request.build_opener(NoRedirect()).open(req, timeout=20) as res:
                status, raw = res.status, res.read(65537)
        except urllib.error.HTTPError as error:
            raise DomainError(safe_write_error(kind, error)) from None
        except OSError:
            raise DomainError("Write outcome unknown; inspect before retry") from None
        if status not in (200, 201) or len(raw) > 65536:
            raise DomainError("Write outcome unverified")
        response = json.loads(raw)
        if response.get("success") is not True or (response.get("result") or {}).get("name") != HOST:
            raise DomainError("Cloudflare write identity unverified")


def attach(reader, writer, confirm, probe=probe_alias, *, fresh_sha=None):
    if confirm != HOST or reader.account != writer.account:
        raise DomainError("Exact host confirmation and account required")
    state, root, zone, target = inventory(reader, probe, fresh_sha=fresh_sha)
    print("PAWN_ACTION_DOMAIN_PREWRITE " + json.dumps(
        {"domainPresent": state["custom_domain"] != "absent",
         "dnsPresent": state["dns"] == "owned"}, sort_keys=True), flush=True)
    writes = 0
    if state["custom_domain"] == "absent":
        writer.create("domain", zone, target)
        writes += 1
        state = inspect(reader)  # Pages may automatically create the CNAME.
        if state["pages"] != "owned" or state["custom_domain"] == "absent":
            raise DomainError("Domain ownership not confirmed; inspect before retry")
    if state["dns"] == "absent":
        writer.create("dns", zone, target)
        writes += 1
    state, _, _, _ = inventory(reader, probe, fresh_sha=fresh_sha)
    if state["dns"] != "owned" or state["custom_domain"] == "absent":
        raise DomainError("DNS readback incomplete; inspect before retry")
    return {"host": HOST, "state": "attached_locked_pending_https", "writes": writes,
            "gameReady": False}


def audit(reader, probe=probe_alias, surface=verify_surface, *, fresh_sha=None):
    state, _, _, _ = inventory(reader, probe, fresh_sha=fresh_sha)
    if state["dns"] != "owned" or state["custom_domain"] == "absent":
        raise DomainError("Canonical domain not attached")
    return surface()


def fresh_workflow_sha(env):
    """Only the job that just deployed into a verified empty project may use this path."""
    required = {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
                "GITHUB_REPOSITORY": "evilsysadmin/shadowops-infra", "GITHUB_JOB": "deploy-locked",
                "GITHUB_WORKFLOW_REF": "evilsysadmin/shadowops-infra/.github/workflows/pawn-action-locked-pages-deploy.yml@refs/heads/main",
                "GITHUB_RUN_ATTEMPT": "1"}
    sha = env.get("GITHUB_SHA", "")
    if any(env.get(k) != v for k, v in required.items()) or not re.fullmatch(r"[a-f0-9]{40}", sha):
        raise DomainError("Fresh holding workflow context required")
    return sha


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("inspect", "attach", "audit", "attach-fresh", "audit-fresh"))
    parser.add_argument("--confirm", default="")
    args = parser.parse_args(argv)
    try:
        fresh_sha = fresh_workflow_sha(os.environ) if args.action.endswith("-fresh") else None
        reader = CloudflareReadClient(os.environ)
        if args.action in ("attach", "attach-fresh"):
            result = attach(reader, Writer(os.environ), args.confirm, fresh_sha=fresh_sha)
        elif args.action in ("audit", "audit-fresh"):
            result = audit(reader, fresh_sha=fresh_sha)
        else:
            state, _, _, _ = inventory(reader)
            result = {"host": HOST, **state, "gameReady": False}
    except (InventoryError, ValueError, OSError, TypeError, AttributeError) as error:
        # Never log raw provider bodies or credentials.
        message = str(error) if isinstance(error, (InventoryError, DomainError)) else type(error).__name__
        print("PAWN_ACTION_DOMAIN_BLOCKED " + message, file=sys.stderr)
        return 1
    print("PAWN_ACTION_DOMAIN_" + args.action.upper() + " " + json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
