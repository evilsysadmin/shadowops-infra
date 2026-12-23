"""Shared Pages project reconciliation and bounded HTTP write transport.

Only trusted adapters choose project identity, inventory inspector and client.
The client retains its existing scoped mutation rules; transport is not authorization.
"""

import json
import urllib.error
import urllib.request

def safe_provider_code(raw):
    """Return only one bounded numeric Cloudflare API code; never the response text."""
    if not isinstance(raw, bytes) or len(raw) > 8192:
        return None
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError):
        return None
    if not isinstance(value, dict) or not isinstance(value.get("errors"), list):
        return None
    codes = [row.get("code") for row in value["errors"]
             if isinstance(row, dict) and type(row.get("code")) is int
             and 0 < row["code"] <= 999999999]
    return str(codes[0]) if len(codes) == 1 else None



def write_authorized(*, api, token, method, path, value, error):
    """Send an already authorized adapter request, without retrying mutations."""
    req = urllib.request.Request(
        api + path,
        method=method,
        data=json.dumps(value).encode("utf-8"),
        headers={"Authorization": "Bearer " + token,
                 "Accept": "application/json", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            status, raw = response.status, response.read(2_000_001)
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read(2_000_001)
    except urllib.error.URLError:
        raise error("Cloudflare unavailable") from None
    if status not in (200, 201) or len(raw) > 2_000_000:
        code = safe_provider_code(raw)
        # Only the numerical HTTP status and provider code are admissible
        # outside this module. Never propagate provider message/pointer.
        raise error("Cloudflare write rejected (HTTP " + str(status) + ")"
                             + (" API " + code if code is not None else ""))
    try:
        result = json.loads(raw)
    except (ValueError, UnicodeError):
        raise error("Cloudflare returned invalid JSON") from None
    if not isinstance(result, dict) or result.get("success") is not True:
        raise error("Cloudflare rejected Pages mutation")
    return result.get("result")


def policy_settings(project, *, error):
    """Pure fail-closed policy calculation, shared by plans and writes."""
    if not isinstance(project, dict):
        raise error("Unexpected Pages project")
    configs = project.get("deployment_configs") or {}
    if not isinstance(configs, dict):
        raise error("Unexpected Pages environment configuration")
    settings = {}
    needs_patch = False
    for mode in ("production", "preview"):
        original = configs.get(mode) or {}
        if not isinstance(original, dict):
            raise error("Unexpected Pages environment mode")
        flags = original.get("compatibility_flags") or []
        if not isinstance(flags, list) or any(not isinstance(f, str) for f in flags):
            raise error("Invalid Pages compatibility flags")
        if "global_fetch_private_origin" in flags:
            raise error("Identity HTTPS origin must remain public-routed")
        settings[mode] = {
            "fail_open": False,
            "compatibility_flags": sorted(set(flags) | {"global_fetch_strictly_public"}),
        }
        if original.get("fail_open") is not False or "global_fetch_strictly_public" not in flags:
            needs_patch = True
    return settings, needs_patch


def ensure(client, *, project_name, inspect, error):
    # Verify ownership of the *entire* dedicated resource set before writing.
    inventory = inspect(client)
    path = "/accounts/" + client.account + "/pages/projects/" + project_name
    if inventory["project"] == "absent":
        if inventory["domain"] != "absent" or inventory["dns"] != "absent":
            raise error("Orphaned Pages domain/DNS cannot be adopted")
        created = client.write("POST", "/accounts/" + client.account + "/pages/projects", {
            "name": project_name, "production_branch": "main",
        })
        if not isinstance(created, dict) or created.get("name") != project_name:
            raise error("Pages project creation returned foreign identity")
    inventory = inspect(client)
    if inventory["project"] != "present":
        raise error("Dedicated project not visible after creation")
    project = client.get(path)
    settings, needs_patch = policy_settings(project, error=error)
    # Keep converged Pages policies untouched; only repair observed drift.
    if needs_patch:
        client.write("PATCH", path, {"deployment_configs": settings})
    updated = client.get(path)
    if not isinstance(updated, dict):
        raise error("Cannot verify post-write project")
    current = updated.get("deployment_configs") or {}
    for mode in ("production", "preview"):
        cfg = current.get(mode) or {}
        if cfg.get("fail_open") is not False or (
            "global_fetch_strictly_public" not in (cfg.get("compatibility_flags") or [])
        ) or "global_fetch_private_origin" in (cfg.get("compatibility_flags") or []):
            raise error("Pages identity policy did not converge")
    # Reclassify ownership after verification; NEVER assign domain/DNS or publish assets.
    after = inspect(client)
    if after["project"] != "present":
        raise error("Pages project ownership changed")
    return {
        "project": project_name, "production_fail_open": "false",
        "preview_fail_open": "false", "domain": after["domain"], "dns": after["dns"],
        "deployed": "false",
    }

