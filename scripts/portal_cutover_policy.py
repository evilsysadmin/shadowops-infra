#!/usr/bin/env python3
"""Explicit reviewed portal-only fail-closed policy change; never deploy or bind."""
import hmac
import json
import os
import re
import sys

import portal_cutover_preflight as preflight
import portal_main_admission as admission
import portal_pages as portal
import project_pages_inventory as pages

CONFIRM = "SET_PORTAL_STAGING_FAIL_CLOSED"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


class ApplyBlocked(ValueError):
    pass


def review_from_parts(env):
    # Some workflow dispatch clients truncate long fields. Each half remains
    # a strict 128-bit hex string; the complete SHA256 is still compared.
    parts = [env.get(key, "") for key in ("PORTAL_REVIEW_DIGEST_A", "PORTAL_REVIEW_DIGEST_B")]
    if not all(isinstance(part, str) and re.fullmatch(r"[a-f0-9]{32}", part) for part in parts):
        raise ApplyBlocked("Two exact 32-character review digest halves required")
    return "sha256:" + "".join(parts)


def require_context(env):
    expected = {"GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REPOSITORY": "evilsysadmin/shadowops-infra",
                "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ATTEMPT": "1",
                "PORTAL_POLICY_CONFIRM": CONFIRM}
    if any(env.get(k) != v for k, v in expected.items()):
        raise ApplyBlocked("Explicit reviewed staging policy dispatch required")
    if not DIGEST.fullmatch(env.get("PORTAL_REVIEW_DIGEST", "")):
        raise ApplyBlocked("Expected reviewed policy digest required")
    if (not admission.SHA.fullmatch(env.get("REVIEWED_INFRA_SHA", ""))
            or env.get("GITHUB_SHA") != env.get("REVIEWED_INFRA_SHA")):
        raise ApplyBlocked("Reviewed Infra revision required")
    tokens = [env.get(k, "") for k in ("CLOUDFLARE_INVENTORY_READ_TOKEN", "CLOUDFLARE_API_TOKEN")]
    if not all(tokens) or tokens[0] == tokens[1]:
        raise ApplyBlocked("Separate existing inventory and write credentials required")


def apply(reader, writer, *, env, fence):
    require_context(env)
    if reader.account != writer.account or writer.account != env.get("CLOUDFLARE_ACCOUNT_ID"):
        raise ApplyBlocked("Portal inventory and mutation accounts differ")
    reviewed = env["PORTAL_REVIEW_DIGEST"]
    fence()
    initial = preflight.owned_snapshot(reader)
    initial_plan = preflight.plan_snapshot(initial)
    if not hmac.compare_digest(initial_plan["review_digest"], reviewed):
        raise ApplyBlocked("Portal cutover plan changed since review")
    predecessor = pages.canonical_identity(initial["canonical_deployment"])
    _, settings, drift, bound = preflight.policy(initial)
    # This operation is a preliminary policy-only transition. Never change
    # a populated binding configuration or use it to create a credential.
    if bound:
        raise ApplyBlocked("Portal already has a binding; separate review required")
    if not drift:
        return {"status": "already-fail-closed", **initial_plan}
    fresh = preflight.owned_snapshot(reader)
    if not hmac.compare_digest(preflight.plan_snapshot(fresh)["review_digest"], reviewed):
        raise ApplyBlocked("Portal predecessor or policy changed before write")
    fence()
    path = "/accounts/" + writer.account + "/pages/projects/" + portal.PROJECT
    status, result = writer.request("PATCH", path, {"deployment_configs": settings})
    if status != 200 or not isinstance(result, dict) or result.get("name") != portal.PROJECT:
        raise ApplyBlocked("Policy write outcome unverified; inspect before retry")
    after = preflight.owned_snapshot(reader)
    if pages.canonical_identity(after["canonical_deployment"]) != predecessor:
        raise ApplyBlocked("Canonical deployment changed during policy operation")
    observed, _, remaining_drift, bound = preflight.policy(after)
    if remaining_drift or bound or any(
            {k: observed[mode][k] for k in ("fail_open", "compatibility_flags")}
            != settings[mode] for mode in ("production", "preview")):
        raise ApplyBlocked("Portal policy outcome unverified; inspect before retry")
    return {"status": "policy-only-reconciled", **preflight.plan_snapshot(after)}


def main():
    env = dict(os.environ)
    try:
        env['PORTAL_REVIEW_DIGEST'] = review_from_parts(env)
        require_context(env)
        reader = preflight.Reader({"CLOUDFLARE_ACCOUNT_ID": env["CLOUDFLARE_ACCOUNT_ID"],
                                   "CLOUDFLARE_API_TOKEN": env["CLOUDFLARE_INVENTORY_READ_TOKEN"]})
        writer = portal.CloudflareClient(env)
        result = apply(reader, writer, env=env, fence=admission.main)
        print("PORTAL_POLICY_APPLIED " + json.dumps(result, sort_keys=True))
        return 0
    except Exception:
        print("PORTAL_POLICY_BLOCKED; inspect before retry", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
