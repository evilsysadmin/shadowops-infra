#!/usr/bin/env python3
"""Read-only operator preflight for the dedicated fleet observer credentials.

Checks repository-scoped metadata, not secret contents or provider permissions.
No secret creation, dispatch, deployment, environment inheritance or writes.
"""
import json
import subprocess

REPO = "github.com/evilsysadmin/shadowops-infra"
OWNER = "evilsysadmin"
REQUIRED = (
    "SHADOWOPS_SOURCE_READ_APP_PRIVATE_KEY",
    "CLOUDFLARE_INVENTORY_READ_TOKEN",
    "CLOUDFLARE_ACCOUNT_ID",
)
CLIENT = "SHADOWOPS_SOURCE_READ_APP_CLIENT_ID"
MODE = "SHADOWOPS_SOURCE_READ_AUTH"


def read_gh(args):
    result = subprocess.run(["gh", *args], capture_output=True, text=True,
                            timeout=30, check=True)
    return json.loads(result.stdout)


def metadata(rows, *, values=False):
    if not isinstance(rows, list):
        raise ValueError("Invalid metadata inventory")
    found = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Invalid metadata entry")
        name = row.get("name")
        if not isinstance(name, str) or not name or name in found:
            raise ValueError("Invalid metadata name")
        value = row.get("value") if values else True
        if values and not isinstance(value, str):
            raise ValueError("Invalid variable value")
        found[name] = value
    return found


def inspect(read=read_gh, emit=print):
    try:
        account = read(["api", "--hostname", "github.com", "user", "--jq", "."])
        if not isinstance(account, dict) or account.get("login") != OWNER:
            emit("FLEET_OBSERVER_BLOCKED: wrong GitHub account; select evilsysadmin")
            return 2
        secrets = metadata(read(["secret", "list", "--repo", REPO, "--json", "name"]))
        variables = metadata(read(["variable", "list", "--repo", REPO,
                                   "--json", "name,value"]), values=True)
    except (OSError, ValueError, subprocess.SubprocessError):
        emit("FLEET_OBSERVER_UNKNOWN: unable to inspect GitHub configuration; check gh auth/access")
        return 2
    missing = False
    for name in REQUIRED:
        present = name in secrets
        emit(f"{name}: {'present' if present else 'absent at repository scope'}")
        missing |= not present
    present = bool(variables.get(CLIENT, "").strip())
    emit(f"{CLIENT}: {'present' if present else 'missing or empty'}")
    missing |= not present
    app_mode = variables.get(MODE) == "github-app"
    emit(f"{MODE}: {'github-app enabled' if app_mode else 'github-app not enabled'}")
    missing |= not app_mode
    if missing:
        emit("FLEET_OBSERVER_BLOCKED: see docs/project-onboarding.md operator runbook")
        return 1
    emit("FLEET_OBSERVER_METADATA_READY: presence only; validate App installation, token scopes and a live observation")
    return 0


if __name__ == "__main__":
    raise SystemExit(inspect())
