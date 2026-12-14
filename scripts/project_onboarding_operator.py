#!/usr/bin/env python3
"""One staging onboarding entrypoint; dispatch only existing reviewed workflows."""
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

import project_onboarding as onboarding
import oci_a1_ssh as access

REPO = "github.com/evilsysadmin/shadowops-infra"
OWNER = "evilsysadmin"
COMMON = "project-onboarding.yml"
DNS = "pawn-action-domain-reconcile.yml"
IDENTITY = "pawn-action-protected-pages.yml"
RELEASE = "pawn-action-private-release.yml"
RELEASE_MODES = {"release-prepare": "prepare", "release-activate": "activate", "release-audit": "audit"}


def workflow(project, mode, confirm="", *, source_sha="", root=onboarding.ROOT):
    item = onboarding.catalog(root).get(project)
    onboarding.require(item is not None, "Unknown staging project; use MODE=scaffold")
    onboarding.require(not source_sha or mode in RELEASE_MODES, "SOURCE_SHA only accepted for release modes")
    if mode == "inspect":
        onboarding.require(not confirm, "Confirmation only accepted for MODE=dns")
        return COMMON, {"project": project, "mode": "inspect"}
    if mode in ("dns", "dns-audit"):
        # The existing Pawn Action operator pins the first deny-only shell.
        # Do not silently route other projects through it.
        onboarding.require(project == "pawn-action"
                           and item["frontend"]["hostname"] == "staging.pawnaction.shadowops.dpdns.org"
                           and item["frontend"]["project"] == "pawn-action-staging",
                           "No reviewed DNS adapter for this project")
        if mode == "dns":
            onboarding.require(confirm == item["frontend"]["hostname"],
                               "MODE=dns requires CONFIRM=exact-staging-hostname")
            return DNS, {"action": "attach", "confirm": confirm}
        onboarding.require(not confirm, "Confirmation only accepted for MODE=dns")
        return DNS, {"action": "audit"}
    if mode == "identity-check" or mode in RELEASE_MODES:
        onboarding.require(project == "pawn-action"
                           and item["identity"]["audience"] == "pawn-action"
                           and item["frontend"]["hostname"] == "staging.pawnaction.shadowops.dpdns.org"
                           and item["frontend"]["project"] == "pawn-action-staging",
                           "No reviewed private release adapter for this project")
        if mode == "identity-check":
            onboarding.require(not confirm, "Unexpected confirmation")
            return IDENTITY, {}
        onboarding.require(re.fullmatch(r"[a-f0-9]{40}", source_sha) is not None,
                           "Release requires exact SOURCE_SHA from reviewed current main")
        operation = RELEASE_MODES[mode]
        fields = {"operation": operation, "source_sha": source_sha}
        if operation == "prepare":
            onboarding.require(not confirm, "Prepare must not include confirmation")
        else:
            onboarding.require(re.fullmatch(r"pawn-action/releases/[a-f0-9]{16}", confirm) is not None,
                               "Use exact CONFIRM from successful release-prepare receipt")
            fields["confirm_release"] = confirm
        return RELEASE, fields
    raise onboarding.OnboardingError("Unsupported remote operation")


def dispatch(name, fields, *, runner=subprocess.run):
    account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                     capture_output=True, text=True, timeout=30, check=True)
    onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
    args = ["gh", "workflow", "run", name, "--ref", "main", "--repo", REPO]
    for key, value in fields.items():
        args.extend(["-f", key + "=" + value])
    runner(args, capture_output=True, text=True, timeout=30, check=True)
    return {"status": "dispatch-submitted", "workflow": name, "inputs": fields,
            "deployment": "not-verified", "game_ready": "not-verified",
            "runs_url": "https://github.com/evilsysadmin/shadowops-infra/actions/workflows/" + name}


def reconcile_identity(project, env, *, root=onboarding.ROOT, runner=subprocess.run):
    item = onboarding.catalog(root).get(project)
    onboarding.require(project == "pawn-action" and item is not None
                       and item["identity"]["audience"] == "pawn-action"
                       and item["frontend"]["hostname"] == "staging.pawnaction.shadowops.dpdns.org",
                       "No reviewed config-only reconciliation for this project")
    vault = env.get("VAULT_OCID", "")
    onboarding.require(re.fullmatch(r"ocid1\.vault\.[A-Za-z0-9._-]{10,200}", vault) is not None,
                       "Set the existing staging VAULT_OCID")
    onboarding.require(not env.get("CI") and not env.get("GITHUB_ACTIONS")
                       and os.geteuid() != 0 and sys.stdin.isatty(),
                       "Interactive workstation operator required")
    host, user, key = access.operator_settings(env)
    cloudflared, ssh = shutil.which("cloudflared"), shutil.which("ssh")
    onboarding.require(bool(cloudflared and ssh), "Cloudflared and SSH required")
    access.check_edge_tls(host)
    args = access.command(cloudflared, ssh, host, user, key)
    args[args.index("StrictHostKeyChecking=ask")] = "StrictHostKeyChecking=yes"
    args[-1:-1] = ["-t", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no"]
    args.append(shlex.join(["sudo", "--", "/usr/local/sbin/shadowops-identity-atlas-project",
                            "reconcile-project", project, vault]))
    # Preserve the live remote operator's sanitized diagnostics. Never retry
    # an ambiguous SSH outcome or bypass root authorization.
    runner(args, timeout=900, check=True)
    return {"status": "identity-reconcile-completed", "project": project,
            "deployment": "not-verified", "game_ready": "not-verified",
            "authenticated_gameplay": "not-verified"}


def apply_pilot(project, env, *, root=onboarding.ROOT, runner=subprocess.run):
    """First release on the existing provisioned staging infrastructure only."""
    item = onboarding.catalog(root).get(project)
    onboarding.require(project == "pawn-action" and item is not None
                       and item["identity"]["audience"] == "pawn-action"
                       and item["frontend"]["hostname"] == "staging.pawnaction.shadowops.dpdns.org"
                       and item["frontend"]["project"] == "pawn-action-staging",
                       "No reviewed apply adapter for this project")
    onboarding.require(not env.get("CI") and not env.get("GITHUB_ACTIONS")
                       and os.geteuid() != 0 and sys.stdin.isatty(),
                       "Interactive workstation operator required")
    # Validate credentials and source identity before contacting the A1.
    account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                     capture_output=True, text=True, timeout=30, check=True)
    onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
    source = runner(["gh", "api", "--hostname", "github.com",
                     "repos/evilsysadmin/pawn-action/commits/main", "--jq", ".sha"],
                    capture_output=True, text=True, timeout=30, check=True).stdout.strip()
    onboarding.require(re.fullmatch(r"[a-f0-9]{40}", source) is not None,
                       "Exact source main unavailable")
    # Fail before any write if the existing canonical domain is inaccessible.
    public = onboarding.public_reachability(project, root=root)
    onboarding.require(public.get("status") == "observed"
                       and public.get("http_status") in (401, 503),
                       "Expected protected staging or holding response unavailable")
    reconcile_identity(project, env, root=root, runner=runner)
    # The protected workflow independently admits the exact main push/artifact,
    # derives its immutable receipt and checks DNS/Pages before publishing.
    result = dispatch(RELEASE, {"operation": "reconcile", "source_sha": source}, runner=runner)
    return {**result, "project": project, "scope": "existing-provisioned-staging",
            "identity": "reconcile-completed", "authenticated_gameplay": "not-verified"}


def run(env, *, root=onboarding.ROOT, runner=subprocess.run):
    project, mode = env.get("PROJECT", ""), env.get("MODE", "plan")
    confirm = env.get("CONFIRM", "")
    source_sha = env.get("SOURCE_SHA", "")
    onboarding.require(not source_sha or mode in RELEASE_MODES, "SOURCE_SHA only accepted for release modes")
    onboarding.require(onboarding.matches(onboarding.SLUG, project),
                       "Set PROJECT to a valid project slug")
    if mode == "scaffold":
        onboarding.require(not confirm, "Unexpected confirmation")
        return onboarding.scaffold(project, access=env.get("SOURCE_ACCESS", "private"), root=root)
    if mode == "plan":
        onboarding.require(not confirm, "Unexpected confirmation")
        report = onboarding.plan(project, root=root)
        report["operator_commands"] = {
            "public": "make onboard-game PROJECT=" + project + " MODE=public",
            "inspect": "make onboard-game PROJECT=" + project + " MODE=inspect",
        }
        if project == "pawn-action":
            hostname = report["frontend"]["hostname"]
            report["operator_commands"]["dns"] = (
                "make onboard-game PROJECT=pawn-action MODE=dns CONFIRM=" + hostname)
            report["operator_commands"]["dns-audit"] = "make onboard-game PROJECT=pawn-action MODE=dns-audit"
            report["operator_commands"].update({
                "apply": "make onboard-game PROJECT=pawn-action MODE=apply",
                "identity-reconcile": "make onboard-game PROJECT=pawn-action MODE=identity-reconcile",
                "identity-check": "make onboard-game PROJECT=pawn-action MODE=identity-check",
                "release-prepare": "make onboard-game PROJECT=pawn-action MODE=release-prepare SOURCE_SHA=EXACT_MAIN_SHA",
                "release-activate": "make onboard-game PROJECT=pawn-action MODE=release-activate SOURCE_SHA=EXACT_MAIN_SHA CONFIRM=EXACT_PREPARE_RECEIPT",
                "release-audit": "make onboard-game PROJECT=pawn-action MODE=release-audit SOURCE_SHA=EXACT_MAIN_SHA CONFIRM=EXACT_PREPARE_RECEIPT",
            })
            report["delivery_runbook"] = "docs/pawn-action-staging.md"
        report["publication_authorized"] = False
        return report
    if mode == "public":
        onboarding.require(not confirm, "Unexpected confirmation")
        return onboarding.public_reachability(project, root=root)
    if mode == "apply":
        onboarding.require(not confirm, "Unexpected confirmation")
        return apply_pilot(project, env, root=root, runner=runner)
    if mode == "identity-reconcile":
        onboarding.require(not confirm, "Unexpected confirmation")
        return reconcile_identity(project, env, root=root, runner=runner)
    name, fields = workflow(project, mode, confirm, source_sha=source_sha, root=root)
    onboarding.require(not env.get("CI") and not env.get("GITHUB_ACTIONS"),
                       "Remote dispatch is operator-only, not CI")
    return dispatch(name, fields, runner=runner)


def main():
    if len(sys.argv) != 1:
        print("ONBOARD_GAME_BLOCKED: use PROJECT and MODE", file=sys.stderr)
        return 2
    try:
        result = run(os.environ)
    except onboarding.OnboardingError as exc:
        print("ONBOARD_GAME_BLOCKED: " + str(exc), file=sys.stderr)
        return 1
    except (OSError, ValueError, subprocess.SubprocessError):
        print("ONBOARD_GAME_BLOCKED: operator request unavailable or outcome unknown; inspect runs before retry",
              file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result.get("status") == "blocked" else 0


if __name__ == "__main__":
    sys.exit(main())
