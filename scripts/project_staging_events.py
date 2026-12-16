"""Local-only activation of reviewed staging event adapters; no secret values."""
import base64
import json
import re
import subprocess

import project_onboarding as onboarding

OWNER = "evilsysadmin"
INFRA = OWNER + "/shadowops-infra"
VARIABLE = "SHADOWOPS_STAGING_AUTO_RELEASE"
SECRET = "SHADOWOPS_INFRA_ACTIONS_TOKEN"
# Explicitly reviewed adapter pins, not caller-provided workflows or repositories.
SHARED_PIN = "448ad13abcd798ac7437c48dea9a629c5f0a9998"
ROUTES = {
    "football-of-matthias": (SHARED_PIN, ("Football · source, visual and Web delivery", "Football · XI match endurance")),
    "snooker-of-matthias": (SHARED_PIN, ("Snooker 3D POC · test and build",)),
    "pawn-action": ("67178752874ddd180d4f033345a5316afa15407d", ("Pawn Action · Godot / Web CI",)),
}


def operate(project, mode, env, *, runner=subprocess.run):
    onboarding.require(not env.get("CI") and not env.get("GITHUB_ACTIONS"),
                       "Event activation is a local operator action, not CI")
    onboarding.require(project in ROUTES, "No reviewed staging event adapter for this project")
    onboarding.require(mode in ("events-status", "events-enable", "events-disable"),
                       "Unknown event activation mode")
    repo = OWNER + "/" + project

    def gh(*args):
        return runner(["gh", *args], capture_output=True, text=True,
                      timeout=30, check=True).stdout.strip()

    onboarding.require(gh("api", "--hostname", "github.com", "user", "--jq", ".login") == OWNER,
                       "Select the evilsysadmin GitHub account")
    variables = json.loads(gh("variable", "list", "--repo", repo, "--json", "name,value"))
    values = [v["value"] for v in variables if v["name"] == VARIABLE]
    onboarding.require(len(values) <= 1, "Ambiguous activation variable")
    current = values[0] if values else None
    onboarding.require(current in (None, "enabled", "disabled"), "Unexpected activation variable value")
    # Disabling must remain possible even if an adapter or credential disappeared.
    if mode == "events-disable":
        if current != "disabled":
            gh("variable", "set", VARIABLE, "--body", "disabled", "--repo", repo)
        return {"project": project, "status": "disabled", "changed": current != "disabled",
                "deployment": "not-verified"}
    pin, workflows = ROUTES[project]
    head = gh("api", "--hostname", "github.com", "repos/" + repo + "/commits/main", "--jq", ".sha")
    onboarding.require(re.fullmatch(r"[a-f0-9]{40}", head) is not None, "Invalid source main SHA")
    raw = gh("api", "--hostname", "github.com",
             "repos/" + repo + "/contents/.github/workflows/staging-notify.yml?ref=" + head,
             "--jq", ".content")
    adapter = base64.b64decode(raw).decode("utf-8")
    use = INFRA + "/.github/workflows/game-staging-signal.yml@" + pin
    onboarding.require(re.findall(r"(?m)^\s+uses:\s*(\S+)\s*$", adapter) == [use]
                       and "  workflow_run:" in adapter
                       and "    types: [completed]" in adapter
                       and "    branches: [main]" in adapter
                       and "    workflows: [" + ", ".join("'" + w + "'" for w in workflows) + "]" in adapter
                       and "infra_actions_token: ${{ secrets.SHADOWOPS_INFRA_ACTIONS_TOKEN }}" in adapter
                       and "secrets: inherit" not in adapter,
                       "Current main has no approved staging adapter")
    names = json.loads(gh("secret", "list", "--repo", repo, "--json", "name"))
    present = any(s["name"] == SECRET for s in names)
    if mode == "events-enable":
        onboarding.require(present, "Approved dispatch secret is absent or not visible; verify custody")
        # Recheck source immediately before writing repository configuration.
        onboarding.require(gh("api", "--hostname", "github.com", "repos/" + repo + "/commits/main",
                              "--jq", ".sha") == head, "Source main changed; inspect and retry")
        if current != "enabled":
            gh("variable", "set", VARIABLE, "--body", "enabled", "--repo", repo)
    return {"project": project, "status": "configured" if mode == "events-enable" else "observed",
            "activation": "enabled" if mode == "events-enable" else current or "unset",
            "changed": mode == "events-enable" and current != "enabled",
            "source_sha": head, "adapter_pin": pin, "dispatch_secret_present": present,
            "credential_scope": "operator-reviewed-not-proven",
            "handoff": "not-verified", "deployment": "not-verified"}
