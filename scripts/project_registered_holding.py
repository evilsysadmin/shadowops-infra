#!/usr/bin/env python3
"""Deny-all holding shell for an eligible registered staging Pages project.

Only local shell construction and GET-only provider/guest checks live here.
The protected workflow owns the separate, single direct-upload operation.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.request

import project_onboarding as onboarding
import project_pages_inventory as pages
import project_registered_pages_provision as registered
import project_staging_protection as protection

WORKER = b"""const headers = {'Cache-Control':'no-store, max-age=0','X-Content-Type-Options':'nosniff','X-ShadowOps-Holding-Shell':'deny-only-v1'};
export default {fetch(request) { return new Response(request.method === 'HEAD' ? null : 'Not found', {status:404, headers}); }};
"""
FALLBACK = b"<!doctype html><title>Staging unavailable</title>\n"
FILES = {"_worker.js": WORKER, "index.html": FALLBACK}
PATHS = ("/", "/index.html", "/release.json", "/_worker.js", "/assets/probe.js")
SHA = re.compile(r"[a-f0-9]{40}\Z")


class HoldingBlocked(ValueError):
    pass


def build(project, directory, *, root=onboarding.ROOT):
    registered._locked_target(project, root)
    if directory.exists() or directory.is_symlink() or not directory.parent.is_dir():
        raise HoldingBlocked("New holding directory required")
    directory.mkdir(mode=0o700)
    for name, content in FILES.items():
        (directory / name).write_bytes(content)
    return verify_shell(project, directory, root=root)


def verify_shell(project, directory, *, root=onboarding.ROOT):
    registered._locked_target(project, root)
    if directory.is_symlink() or not directory.is_dir() or {p.name for p in directory.iterdir()} != set(FILES):
        raise HoldingBlocked("Unexpected holding shell contents")
    for name, content in FILES.items():
        path = directory / name
        if (path.is_symlink() or not path.is_file() or path.stat().st_size != len(content)
                or path.read_bytes() != content):
            raise HoldingBlocked("Holding shell differs from reviewed bytes")
    return {"project": project, "worker_sha256": hashlib.sha256(WORKER).hexdigest(),
            "game_files": 0, "deployment": "not-executed"}


def inventory(project, client, *, root=onboarding.ROOT, empty, allow_routing=False, bound=False, private_r2_bound=False):
    name, host = registered._locked_target(project, root)
    state, snapshot = pages._inspect(client, project_name=name, hostname=host)
    state_tuple = tuple(state[k] for k in ("project", "domain", "dns"))
    allowed = (registered.EMPTY, ("present", "present", "absent"), registered.OWNED) if allow_routing else (registered.EMPTY,)
    if state_tuple not in allowed:
        raise HoldingBlocked("Dedicated unrouted Pages project required")
    binding = None
    if bound:
        from project_registered_identity import ConsumerPolicy
        binding = ConsumerPolicy(project, root=root).plan()["credential_binding"]
    buckets = {}
    if private_r2_bound:
        import project_private_r2 as private_r2
        if not bound:
            raise HoldingBlocked("Private R2 binding requires the isolated Identity binding")
        buckets = {"PRIVATE_R2": {"name": private_r2.target(project, root=root)["bucket"]}}
    configs = snapshot.get("deployment_configs") if isinstance(snapshot, dict) else None
    if not isinstance(configs, dict):
        raise HoldingBlocked("Pages protection unavailable")
    for mode in ("production", "preview"):
        cfg = configs.get(mode)
        if (not isinstance(cfg, dict) or cfg.get("fail_open") is not False
                or not isinstance(cfg.get("compatibility_flags"), list)
                or "global_fetch_strictly_public" not in cfg["compatibility_flags"]
                or "global_fetch_private_origin" in cfg["compatibility_flags"]):
            raise HoldingBlocked("Pages protection not fail-closed")
        variables = cfg.get("env_vars") or {}
        if binding and mode == "production":
            if (not isinstance(variables, dict) or set(variables) != {binding}
                    or not isinstance(variables[binding], dict)
                    or variables[binding].get("type") != "secret_text"):
                raise HoldingBlocked("Expected isolated secret binding absent")
        elif variables:
            raise HoldingBlocked("Unexpected Pages binding")
        expected_buckets = buckets if mode == "production" else {}
        if (cfg.get("r2_buckets") or {}) != expected_buckets:
            raise HoldingBlocked("Unexpected Pages R2 binding")
        for field in ("kv_namespaces", "d1_databases",
                      "durable_object_namespaces", "services", "ai_bindings",
                      "analytics_engine_datasets", "queues"):
            if cfg.get(field):
                raise HoldingBlocked("Unexpected Pages binding")
    if empty:
        pages.require_empty_deployments(client, project_name=name, snapshot=snapshot)
    return name, snapshot


def preflight(project, directory, client, *, read_token, deploy_token, root=onboarding.ROOT):
    if not read_token or not deploy_token or read_token == deploy_token:
        raise HoldingBlocked("Separate inventory and project deploy credentials required")
    verify_shell(project, directory, root=root)
    name, _ = inventory(project, client, root=root, empty=True)
    return {"project": name, "holding": "ready-for-one-upload", "game_files": 0}


def probe(host, path, method):
    request = urllib.request.Request("https://" + host + path, method=method,
        headers={"User-Agent": "ShadowOps-Holding-Audit/1.0", "Cache-Control": "no-cache"})
    try:
        try:
            response = urllib.request.build_opener(protection.NoRedirect()).open(request, timeout=12)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            headers = {key.lower(): value.lower() for key, value in response.headers.items()}
            body = response.read(1025)
            if (response.status != 404 or "location" in headers or "set-cookie" in headers
                    or "no-store" not in headers.get("cache-control", "")
                    or headers.get("x-content-type-options") != "nosniff"
                    or headers.get("x-shadowops-holding-shell") != "deny-only-v1"
                    or (method != "HEAD" and body != b"Not found")):
                raise HoldingBlocked("Guest denial not verified")
    except (OSError, urllib.error.URLError):
        raise HoldingBlocked("Holding alias unavailable") from None


def postflight(project, sha, client, *, root=onboarding.ROOT, check=probe, allow_routing=False, require_owned=False, bound=False, private_r2_bound=False):
    if not isinstance(sha, str) or not SHA.fullmatch(sha):
        raise HoldingBlocked("Exact Infra revision required")
    name, snapshot = inventory(project, client, root=root, empty=False, allow_routing=allow_routing,
                               bound=bound, **({"private_r2_bound": True} if private_r2_bound else {}))
    latest, canonical = snapshot.get("latest_deployment"), snapshot.get("canonical_deployment")
    if (not isinstance(canonical, dict) or not canonical.get("id")
            or not isinstance(latest, dict) or latest.get("id") != canonical["id"]
            or pages.canonical_source_sha(canonical) != sha):
        raise HoldingBlocked("Exact canonical holding deployment not verified")
    path = "/accounts/" + client.account + "/pages/projects/" + name
    rows = client.get(path + "/deployments?per_page=2&page=1")
    if (not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict)
            or rows[0].get("id") != canonical["id"]):
        raise HoldingBlocked("Ambiguous holding deployment inventory")
    for host in protection.alias_hosts(snapshot, name):
        for path in PATHS:
            for method in ("GET", "HEAD", "POST"):
                check(host, path, method)
    if allow_routing:
        state = pages.inspect(client, project_name=name, hostname=registered._locked_target(project, root)[1])
        if require_owned and tuple(state[k] for k in ("project", "domain", "dns")) != registered.OWNED:
            raise HoldingBlocked("Exact routed domain ownership required")
        if state["domain"] == "present" and state["dns"] == "present":
            for path in PATHS:
                for method in ("GET", "HEAD", "POST"):
                    check(registered._locked_target(project, root)[1], path, method)
    return {"project": name, "holding": "guest-denial-observed", "source_sha": sha,
            "dns": "not-attached", "game_ready": False}


def blocked_reason(error):
    """Only the fixed messages of our own contract errors; never provider text."""
    fixed = (HoldingBlocked, pages.InventoryError, protection.ProtectionError, registered.ProvisionError)
    if isinstance(error, fixed) and len(error.args) == 1 and isinstance(error.args[0], str) \
            and re.fullmatch(r"[A-Za-z][A-Za-z0-9 ,:/_.-]{0,119}", error.args[0]):
        return "reason=" + error.args[0].replace(" ", "-")
    return "reason=" + type(error).__name__


def main(argv, *, env=None):
    env = os.environ if env is None else env
    try:
        if len(argv) == 3 and argv[0] == "build":
            result = build(argv[1], Path(argv[2]))
        elif len(argv) == 3 and argv[0] == "preflight":
            client = pages.CloudflareClient(env)
            result = preflight(argv[1], Path(argv[2]), client,
                               read_token=env.get("CLOUDFLARE_API_TOKEN", ""),
                               deploy_token=env.get("PAGES_DEPLOY_TOKEN", ""))
        elif len(argv) == 3 and argv[0] == "postflight":
            result = postflight(argv[1], argv[2], pages.CloudflareClient(env))
        else:
            raise HoldingBlocked("Invalid holding operation")
        print("REGISTERED_HOLDING_VERIFIED " + json.dumps(result, sort_keys=True))
        return 0
    except (ValueError, OSError, TypeError, KeyError) as error:
        print("REGISTERED_HOLDING_BLOCKED " + blocked_reason(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
