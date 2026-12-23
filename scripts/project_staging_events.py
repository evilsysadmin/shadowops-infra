"""Local-only activation of reviewed staging event adapters; no secret values."""
import json
import re
import subprocess

import project_onboarding as onboarding

OWNER = "evilsysadmin"
VARIABLE = "SHADOWOPS_STAGING_AUTO_RELEASE"
SECRET = "SHADOWOPS_INFRA_ACTIONS_TOKEN"
# Explicitly reviewed adapter pins, not caller-provided workflows or repositories.
SHARED_PIN = "448ad13abcd798ac7437c48dea9a629c5f0a9998"
ROUTES = {
    "football-of-matthias": (SHARED_PIN, ("Football · source, visual and Web delivery", "Football · XI match endurance")),
    "snooker-of-matthias": (SHARED_PIN, ("Snooker 3D POC · test and build",)),
    "pawn-action": ("67178752874ddd180d4f033345a5316afa15407d", ("Pawn Action · Godot / Web CI",)),
    "matthias-bridge-squad": ("a961201748dd50c325bd650a893c463ab5cc0c41", ("Bridge Squad · browser tests (public Pages delivery disabled)",)),
}
# Exact reviewed adapter blobs and their corresponding immutable workflow pins.
# Retain the previous Football adapter during the explicit rollout/rollback.
ADAPTER_BLOBS = {
    "football-of-matthias": {
        "44e20a4481f60f0bbc97125027ca49821d6655dd": SHARED_PIN,
        "2b739db87123b1132d654fff607715b65aa838ea": "c9bd327059158798f417a6834eae72408a11ff6b",
    },
    "snooker-of-matthias": {"5f38dbc3c7253fb865d16ca8453d1445457813f1": SHARED_PIN},
    "pawn-action": {"b31e042c7861523923b98f580dbbed95ea609993": ROUTES["pawn-action"][0]},
    "matthias-bridge-squad": {"215f8567bd36d4bf7ec4cdc4b6d78e9e3ecf3df8": ROUTES["matthias-bridge-squad"][0]},
}


def operate(project, mode, env, *, runner=subprocess.run):
    onboarding.require(not env.get("CI") and not env.get("GITHUB_ACTIONS"),
                       "Event activation is a local operator action, not CI")
    onboarding.require(project in ROUTES, "No reviewed staging event adapter for this project")
    onboarding.require(mode in ("events-status", "events-enable", "events-disable"),
                       "Unknown event activation mode")
    repo = OWNER + "/" + project
    qualified_repo = "github.com/" + repo

    def gh(*args):
        return runner(["gh", *args], capture_output=True, text=True,
                      timeout=30, check=True).stdout.strip()

    onboarding.require(gh("api", "--hostname", "github.com", "user", "--jq", ".login") == OWNER,
                       "Select the evilsysadmin GitHub account")
    def read_activation():
        variables = json.loads(gh("variable", "list", "--repo", qualified_repo, "--json", "name,value"))
        values = [v["value"] for v in variables if v["name"] == VARIABLE]
        onboarding.require(len(values) <= 1, "Ambiguous activation variable")
        return values[0] if values else None

    def write_activation(value):
        gh("variable", "set", VARIABLE, "--body", value, "--repo", qualified_repo)
        onboarding.require(read_activation() == value,
                           "Activation write not verified; inspect repository variable before retrying")

    current = read_activation()
    # Emergency disable must work even with a malformed value or missing adapter.
    if mode == "events-disable":
        if current != "disabled":
            write_activation("disabled")
        return {"project": project, "status": "disabled", "changed": current != "disabled",
                "deployment": "not-verified"}
    onboarding.require(current in (None, "enabled", "disabled"), "Unexpected activation variable value")
    head = gh("api", "--hostname", "github.com", "repos/" + repo + "/commits/main", "--jq", ".sha")
    onboarding.require(re.fullmatch(r"[a-f0-9]{40}", head) is not None, "Invalid source main SHA")
    blob = gh("api", "--hostname", "github.com",
              "repos/" + repo + "/contents/.github/workflows/staging-notify.yml?ref=" + head,
              "--jq", ".sha")
    pin = ADAPTER_BLOBS[project].get(blob)
    onboarding.require(pin is not None,
                       "Current main has no approved staging adapter; review exact Git blob")
    names = json.loads(gh("secret", "list", "--repo", qualified_repo, "--json", "name"))
    present = any(s["name"] == SECRET for s in names)
    if mode == "events-enable":
        onboarding.require(present, "Approved dispatch secret is absent or not visible; verify custody")
        # Recheck source immediately before writing repository configuration.
        onboarding.require(gh("api", "--hostname", "github.com", "repos/" + repo + "/commits/main",
                              "--jq", ".sha") == head, "Source main changed; inspect and retry")
        if current != "enabled":
            write_activation("enabled")
    return {"project": project, "status": "configured" if mode == "events-enable" else "observed",
            "activation": "enabled" if mode == "events-enable" else current or "unset",
            "changed": mode == "events-enable" and current != "enabled",
            "source_sha": head, "adapter_pin": pin, "adapter_blob": blob, "dispatch_secret_present": present,
            "credential_scope": "operator-reviewed-not-proven",
            "handoff": "not-verified", "deployment": "not-verified"}
