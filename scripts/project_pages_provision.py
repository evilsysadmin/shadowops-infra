"""Shared Pages project reconciliation; no transport, credentials or DNS writes.

Only trusted adapters choose project identity, inventory inspector and client.
The client retains its existing scoped mutation rules.
"""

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

