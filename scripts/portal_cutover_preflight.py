#!/usr/bin/env python3
"""Read-only, exact-owner staging portal cutover plan. No provider writes."""
import hashlib
import json
import os
import sys

import portal_pages as portal
import project_pages_inventory as pages
import project_pages_provision as provision

BINDING = "SHADOWOPS_UNIVERSE_PORTAL_SERVICE_CREDENTIAL"
OTHER_BINDINGS = ("r2_buckets", "kv_namespaces", "d1_databases",
                  "durable_object_namespaces", "services", "ai_bindings",
                  "analytics_engine_datasets", "queues")


class CutoverBlocked(ValueError):
    pass


class Reader:
    """Reuse the portal-specific no-redirect client, expose GET only."""
    def __init__(self, env):
        self._client = portal.CloudflareClient(env)
        self.account = self._client.account

    def get(self, path):
        return self._client.request("GET", path)[1]


def owned_snapshot(client):
    if (portal.PROJECT, portal.HOST, portal.TARGET) != (
            "shadowops-universe-staging", "staging.shadowops.dpdns.org",
            "shadowops-universe-staging.pages.dev"):
        raise CutoverBlocked("Unexpected portal staging target")
    # Explicit exception for the single Infra-owned root staging portal.
    # Generic game inventory must remain subdomain-only.
    inventory, snapshot = pages._inspect_owned(
        client, project_name=portal.PROJECT, hostname=portal.HOST, dns_label="portal staging")
    if (any(inventory[k] != "present" for k in ("project", "domain", "dns"))
            or not isinstance(snapshot, dict) or snapshot.get("subdomain") != portal.TARGET):
        raise CutoverBlocked("Exact routed portal ownership required")
    return snapshot


def policy(snapshot):
    desired, drift = provision.policy_settings(snapshot, error=CutoverBlocked)
    configs = snapshot.get("deployment_configs")
    if not isinstance(configs, dict):
        raise CutoverBlocked("Pages deployment configuration missing")
    observed = {}
    bound = False
    for mode in ("production", "preview"):
        current = configs.get(mode)
        if not isinstance(current, dict) or type(current.get("fail_open")) is not bool:
            raise CutoverBlocked("Pages failure policy unavailable")
        flags = current.get("compatibility_flags") or []
        variables = current.get("env_vars") or {}
        if not isinstance(variables, dict):
            raise CutoverBlocked("Unexpected Pages variable inventory")
        if variables:
            if (mode != "production" or set(variables) != {BINDING}
                    or not isinstance(variables[BINDING], dict)
                    or variables[BINDING].get("type") != "secret_text"):
                raise CutoverBlocked("Unexpected Pages variable binding")
            bound = True
        if any(current.get(field) for field in OTHER_BINDINGS):
            raise CutoverBlocked("Unexpected Pages resource binding")
        # No raw provider config, env values or credentials in the plan.
        observed[mode] = {"fail_open": current["fail_open"],
                          "public_fetch": "global_fetch_strictly_public" in flags,
                          "compatibility_flags": sorted(set(flags))}
    return observed, desired, drift, bound


def plan_snapshot(snapshot):
    sha, deployment_id = pages.canonical_identity(snapshot.get("canonical_deployment"))
    observed, desired, drift, bound = policy(snapshot)
    # Bind approval to the actual predecessor and observed policy, without
    # exposing deployment IDs or provider binding data in public Actions logs.
    receipt = {"project": portal.PROJECT, "hostname": portal.HOST, "source_sha": sha,
               "deployment_id": deployment_id, "observed": observed,
               "desired": desired, "binding": "configured-unverified" if bound else "absent"}
    digest = "sha256:" + hashlib.sha256(
        json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    build = snapshot.get("build_config")
    # Provider may attach project Web Analytics to Pages builds. Report only
    # presence, never the tag/token or raw provider configuration. Absence
    # does not rule out zone-level edge transformations.
    analytics = ("configured" if isinstance(build,dict) and any(
        isinstance(build.get(k),str) and bool(build[k]) for k in ("web_analytics_tag","web_analytics_token"))
        else "not-observed")
    prerequisites = []
    if drift:
        prerequisites.append("review-fail-closed-policy")
    if not bound:
        prerequisites.append("isolated-portal-binding-absent")
    prerequisites += ["prove-live-identity-session", "prove-sealed-or-deny-only-rollback",
                      "prove-historical-guest-denial", "review-exact-protected-candidate"]
    return {"project": portal.PROJECT, "hostname": portal.HOST, "canonical_sha": sha,
            "policy": {mode: {"fail_open": cfg["fail_open"], "public_fetch": cfg["public_fetch"]}
                       for mode, cfg in observed.items()},
            "policy_drift": drift, "binding": receipt["binding"], "review_digest": digest,
            "pages_web_analytics": analytics,
            "prerequisites": prerequisites, "publication_authorized": False}


def plan(client):
    return plan_snapshot(owned_snapshot(client))


def main(args):
    if args != ["plan"]:
        return 64
    try:
        result = plan(Reader(os.environ))
        print("PORTAL_CUTOVER_PLAN " + json.dumps(result, sort_keys=True))
        return 0
    except Exception:
        print("PORTAL_CUTOVER_PLAN_BLOCKED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
