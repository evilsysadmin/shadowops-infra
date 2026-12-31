#!/usr/bin/env python3
"""Owner-only dispatch of explicitly reviewed staging workflows."""
import datetime as dt
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.request

REPO = "evilsysadmin/shadowops-infra"
REPO_ID = 1421049151
OWNER = "evilsysadmin"
OWNER_ID = 12677236
WORKFLOW = "staging-dispatch-probe.yml"
INVITE_WORKFLOW = "identity-staging-invite-verify.yml"
PRESENCE_WORKFLOW = "pawn-staging-presence-verify.yml"
PRESENCE_COMMAND = re.compile(r"/shadowops staging pawn-presence-verify ([0-9a-f]{40}) ([0-9a-f]{40}) ([0-9a-f]{16})")
CAPACITY_WORKFLOW = "oci-host-probe.yml"
CAPACITY_COMMAND = re.compile(r"/shadowops staging a1-production-(capacity|candidate|load) ([0-9a-f]{40})")
RUNTIME_OBSERVE_COMMAND = re.compile(r"/shadowops staging a1-staging-runtime-observe ([0-9a-f]{40})")
RUNTIME_PILOT_COMMAND = re.compile(r"/shadowops staging a1-staging-runtime-pilot ([0-9a-f]{40})")
RUNTIME_ROOTLESS_COMMAND = re.compile(r"/shadowops staging a1-staging-runtime-rootless ([0-9a-f]{40})")
SHARED_GATE_PILOT_COMMAND = re.compile(r"/shadowops staging a1-staging-shared-gate-pilot ([0-9a-f]{40})")
BACKUP_ACCESS_COMMAND = re.compile(r"/shadowops staging a1-staging-backup-access ([0-9a-f]{40})")
BACKUP_CUSTODY_COMMAND = re.compile(r"/shadowops staging a1-staging-backup-custody ([0-9a-f]{40})")
BACKUP_CUSTODY_WORKFLOW = "a1-registered-backup-custody.yml"
BACKUP_INVENTORY_COMMAND = re.compile(r"/shadowops staging a1-staging-backup-inventory ([0-9a-f]{40})")
FLEET_CENSUS_COMMAND = re.compile(r"/shadowops staging a1-staging-fleet-census ([0-9a-f]{40})")
COMPONENT_STATUS_COMMAND = re.compile(r"/shadowops staging a1-staging-component-status ([0-9a-f]{40})")
RUNTIME_CONTROL_V2_COMMAND = re.compile(r"/shadowops staging a1-staging-runtime-control-v2 ([0-9a-f]{40})")
RUNTIME_CONTROL_COMMAND = re.compile(r"/shadowops staging a1-staging-runtime-control ([0-9a-f]{40})")
RUNTIME_DEDICATED_COMMAND = re.compile(r"/shadowops staging a1-staging-runtime-dedicated ([0-9a-f]{40})")
CONSUMER_WORKFLOW = "project-registered-consumer-onboard.yml"
CONSUMER_COMMAND = re.compile(r"/shadowops staging identity-consumer-(inspect|reconcile) (tactics-of-matthias) ([0-9a-f]{40}) ([0-9a-f]{40}) ([0-9a-f]{40}) (sha256:[0-9a-f]{64})")
REGISTERED_R2_FIRST_WORKFLOW = "project-private-r2-first-publish.yml"
REGISTERED_R2_FIRST_COMMAND = re.compile(r"/shadowops staging backend-r2-first (tactics-of-matthias) ([0-9a-f]{40}) ([0-9a-f]{40}) ([0-9a-f]{40}) ([0-9a-f]{32}) (releases/[a-f0-9]{16}) ([1-9][0-9]{0,18})")
REGISTERED_R2_RELEASE_WORKFLOW = "project-private-r2-release.yml"
REGISTERED_R2_RELEASE_COMMAND = re.compile(r"/shadowops staging backend-r2-release (plan|upload) (tactics-of-matthias) ([0-9a-f]{40}) ([0-9a-f]{40}) (-|releases/[a-f0-9]{16})")
TACTICS_BROWSER_WORKFLOW = "tactics-staging-browser-verify.yml"
TACTICS_BROWSER_COMMAND = re.compile(r"/shadowops staging tactics-browser-verify ([0-9a-f]{40}) ([0-9a-f]{40}) ([0-9a-f]{16})")
REGISTERED_R2_UPDATE_WORKFLOW = "project-private-r2-update.yml"
REGISTERED_R2_UPDATE_COMMAND = re.compile(r"/shadowops staging backend-r2-update (tactics-of-matthias) ([0-9a-f]{40}) ([0-9a-f]{40}) ([0-9a-f]{40})")
REGISTERED_R2_BUCKET_WORKFLOW = "project-private-r2-bucket.yml"
REGISTERED_R2_BUCKET_COMMAND = re.compile(r"/shadowops staging backend-r2-bucket (inventory|create) (tactics-of-matthias) ([0-9a-f]{40})")
BACKEND_DNS_WORKFLOW = "project-registered-backend-dns.yml"
REGISTERED_EDGE_BIND_WORKFLOW = "tactical-staging.yml"
REGISTERED_EDGE_BIND_COMMAND = re.compile(r"/shadowops staging backend-edge-bind (tactical-shadowops) ([0-9a-f]{40}) ([0-9a-f]{40}) ([1-9][0-9]{0,18})")
REGISTERED_RELEASE_CONTROL_WORKFLOW = "a1-registered-release-control.yml"
REGISTERED_RELEASE_CONTROL_COMMAND = re.compile(r"/shadowops staging a1-registered-release ([0-9a-f]{40}) ((?:status|(?:plan|rollback) registered-(?:tactics|tactical)|apply registered-(?:tactics|tactical) [A-Za-z0-9_-]{1,950}|root-policy (?:status [0-9a-f]{64}|recover [0-9a-f]{64}|apply [0-9a-f]{40} [0-9a-f]{64} [0-9a-f]{64})|settle registered-(?:tactics|tactical) (?:committed|rolled-back)|challenge registered-(?:tactics|tactical) (?:predecessor-verified|committed|rolled-back) [0-9a-f]{40} (?:[0-9a-f]{16}|[0-9a-f]{40})))")
REGISTERED_TRAIN_WORKFLOW = "a1-registered-release-train.yml"
REGISTERED_TRAIN_COMMAND = re.compile(r"/shadowops staging a1-registered-train (inspect|release) ([0-9a-f]{40}) (registered-tactical) ([0-9a-f]{64}) ([0-9a-f]{40})")
REGISTERED_TRAIN_REF = REPO+"/.github/workflows/"+REGISTERED_TRAIN_WORKFLOW+"@refs/heads/main"
REGISTERED_ROOT_POLICY_SIGN_WORKFLOW = "a1-registered-root-policy-sign.yml"
REGISTERED_ROOT_POLICY_SIGN_COMMAND = re.compile(r"/shadowops staging a1-registered-root-policy-sign ([0-9a-f]{40}) ([0-9a-f]{40}) ([0-9a-f]{64}) ([0-9a-f]{64})")
REGISTERED_BUDGET_WORKFLOW = "a1-registered-backup-budget.yml"
REGISTERED_BUDGET_COMMAND = re.compile(r"/shadowops staging a1-registered-backup-budget ([0-9a-f]{40}) (registered-tactical|registered-tactics) ([0-9a-f]{64})")
REGISTERED_AUTH_WORKFLOW = "a1-registered-auth-evidence.yml"
REGISTERED_AUTH_COMMAND = re.compile(r"/shadowops staging a1-registered-auth ([0-9a-f]{40}) ([A-Za-z0-9_-]{1,950})")
BACKEND_DNS_RECOVERY_COMMAND = re.compile(r"/shadowops staging backend-dns-recover (tactical-shadowops) ([0-9a-f]{40}) ([0-9a-f]{40}) ([1-9][0-9]{0,18})")
BACKEND_DNS_COMMAND = re.compile(r"/shadowops staging backend-dns (tactics-of-matthias|tactical-shadowops) ([0-9a-f]{40}) ([0-9a-f]{40}) ([1-9][0-9]{0,18})")
BACKEND_FIRST_WORKFLOW = "project-registered-backend-first.yml"
BRIDGE_RELEASE_WORKFLOW = "bridgesquad-staging.yml"
BRIDGE_SOURCE = "evilsysadmin/matthias-bridge-squad"
BRIDGE_SOURCE_ID = 1461829973
BRIDGE_RELEASE_COMMAND = re.compile(r"/shadowops staging (bridge-release|bridge-release-audit) ([0-9a-f]{40}) ([0-9a-f]{40})")
BACKEND_FIRST_COMMAND = re.compile(r"/shadowops staging backend-first (tactics-of-matthias|tactical-shadowops) ([0-9a-f]{40}) ([0-9a-f]{40}) ([1-9][0-9]{0,18})")
BACKEND_FIRST_OBSERVE_COMMAND = re.compile(r"/shadowops staging backend-first-observe (tactics-of-matthias|tactical-shadowops) ([0-9a-f]{40}) ([0-9a-f]{40}) ([1-9][0-9]{0,18})")
BACKEND_TUNNEL_INSPECT_WORKFLOW = "project-registered-backend-tunnel-inspect.yml"
BACKEND_TUNNEL_INSPECT_COMMAND = re.compile(r"/shadowops staging backend-tunnel-inspect (tactics-of-matthias|tactical-shadowops) ([0-9a-f]{40}) ([0-9a-f]{40})")
BACKEND_PREPARE_WORKFLOW = "project-registered-backend-prepare.yml"
BACKEND_PREPARE_COMMAND = re.compile(r"/shadowops staging backend-prepare (tactics-of-matthias|tactical-shadowops) ([0-9a-f]{40}) ([0-9a-f]{40})")
BACKEND_MONGO_WORKFLOW = "project-registered-backend-mongo.yml"
BACKEND_MONGO_COMMAND = re.compile(r"/shadowops staging (backend-mongo-prepare|backend-backup-prepare|backend-backup-inspect) (tactics-of-matthias|tactical-shadowops) ([0-9a-f]{40}) ([0-9a-f]{40})")
BACKEND_PLAN_WORKFLOW = "project-onboarding.yml"
BACKEND_PLAN_COMMAND = re.compile(r"/shadowops staging backend-plan (tactics-of-matthias|tactical-shadowops) ([0-9a-f]{40}) ([0-9a-f]{40})")
LIFECYCLE_WRITER_COMMAND = re.compile(r"/shadowops staging identity-lifecycle-role-writer ([0-9a-f]{40}) ([0-9a-f]{40}) ([1-9][0-9]{0,18}) ([0-9a-f]{64})")
LIFECYCLE_PLAN_WORKFLOW = "identity-staging-lifecycle-role-plan.yml"
LIFECYCLE_PLAN_COMMAND = re.compile(r"/shadowops staging identity-lifecycle-role-(plan|prepare|principals) ([0-9a-f]{40})")
LIFECYCLE_WORKFLOW = "identity-staging-lifecycle-v3.yml"
LIFECYCLE_COMMAND = re.compile(r"/shadowops staging identity-lifecycle-v3-(verify|refresh|prepare|stage-writer|scope|enable) ([0-9a-f]{40}) ([0-9a-f]{40})")
IMAGE_BUILD_WORKFLOW = "identity-service.yml"
IMAGE_BUILD_COMMAND = re.compile(r"/shadowops staging identity-image-build ([0-9a-f]{40})")
UPGRADE_WORKFLOW = "identity-staging-registered-upgrade.yml"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
UPGRADE_COMMAND = re.compile(r"/shadowops staging identity-upgrade ([0-9a-f]{40}) ([0-9a-f]{40}) (sha256:[0-9a-f]{64}) ([0-9a-f]{40}) (sha256:[0-9a-f]{64})")
SHA = re.compile(r"[0-9a-f]{40}")
NUMBER = re.compile(r"[1-9][0-9]{0,18}")
COMMAND = re.compile(r"/shadowops staging (identity-probe|invite-verify) ([0-9a-f]{40}) ([0-9a-f]{40})")


class Blocked(ValueError):
    pass


def require(condition):
    if not condition:
        raise Blocked("dispatch contract")


def owner(user):
    return user.get("id") == OWNER_ID and user.get("login") == OWNER and user.get("type") == "User"


def check_context(env, event_name):
    require(env.get("GITHUB_REPOSITORY") == REPO)
    require(env.get("GITHUB_REPOSITORY_ID") == str(REPO_ID))
    require(env.get("GITHUB_REF") == "refs/heads/main")
    require(env.get("GITHUB_EVENT_NAME") == event_name)
    require(env.get("GITHUB_RUN_ATTEMPT") == "1")
    require(SHA.fullmatch(env.get("GITHUB_SHA", "")))


def authorize(event, env, now):
    check_context(env, "issue_comment")
    require(env.get("GITHUB_ACTOR") == OWNER and env.get("GITHUB_TRIGGERING_ACTOR") == OWNER)
    issue, comment = event["issue"], event["comment"]
    require(event["action"] == "created")
    require(event["repository"]["id"] == REPO_ID and event["repository"]["full_name"] == REPO)
    require(owner(event["sender"]) and owner(comment["user"]) and owner(issue["user"]))
    require(comment["author_association"] == "OWNER" and issue["author_association"] == "OWNER")
    issue_number = env.get("DISPATCH_ISSUE", "")
    require(NUMBER.fullmatch(issue_number) and str(issue["number"]) == issue_number)
    require(issue["state"] == "open" and "pull_request" not in issue)
    require(type(comment["id"]) is int and NUMBER.fullmatch(str(comment["id"])))
    require(comment["created_at"] == comment["updated_at"])
    timestamp = dt.datetime.fromisoformat(comment["created_at"].replace("Z", "+00:00"))
    require(dt.timedelta(0) <= now - timestamp <= dt.timedelta(minutes=15))
    build = IMAGE_BUILD_COMMAND.fullmatch(comment["body"])
    if build is not None:
        infra = build.group(1)
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "identity-image-build", infra, None
    upgrade = UPGRADE_COMMAND.fullmatch(comment["body"])
    if upgrade is not None:
        infra, old_sha, old_digest, new_sha, new_digest = upgrade.groups()
        require(infra == env["GITHUB_SHA"] and old_sha != new_sha and old_digest != new_digest)
        return issue_number, str(comment["id"]), "identity-upgrade", infra, (old_sha, old_digest, new_sha, new_digest)
    presence = PRESENCE_COMMAND.fullmatch(comment["body"])
    if presence is not None:
        infra, identity, release = presence.groups()
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "pawn-presence-verify", infra, (identity, release)
    shared_gate=SHARED_GATE_PILOT_COMMAND.fullmatch(comment["body"])
    if shared_gate is not None:
        infra=shared_gate.group(1)
        require(infra==env["GITHUB_SHA"])
        return issue_number,str(comment["id"]),"a1-staging-shared-gate-pilot",infra,None
    backup_access=BACKUP_ACCESS_COMMAND.fullmatch(comment["body"])
    if backup_access is not None:
        infra=backup_access.group(1)
        require(infra==env["GITHUB_SHA"])
        return issue_number,str(comment["id"]),"a1-staging-backup-access",infra,None
    backup_custody=BACKUP_CUSTODY_COMMAND.fullmatch(comment["body"])
    if backup_custody is not None:
        infra=backup_custody.group(1)
        require(infra==env["GITHUB_SHA"])
        return issue_number,str(comment["id"]),"a1-staging-backup-custody",infra,None
    backup_inventory=BACKUP_INVENTORY_COMMAND.fullmatch(comment["body"])
    if backup_inventory is not None:
        infra=backup_inventory.group(1)
        require(infra==env["GITHUB_SHA"])
        return issue_number,str(comment["id"]),"a1-staging-backup-inventory",infra,None
    fleet_census=FLEET_CENSUS_COMMAND.fullmatch(comment["body"])
    if fleet_census is not None:
        infra=fleet_census.group(1)
        require(infra==env["GITHUB_SHA"])
        return issue_number,str(comment["id"]),"a1-staging-fleet-census",infra,None
    component_status=COMPONENT_STATUS_COMMAND.fullmatch(comment["body"])
    if component_status is not None:
        infra=component_status.group(1)
        require(infra==env["GITHUB_SHA"])
        return issue_number,str(comment["id"]),"a1-staging-component-status",infra,None
    runtime_control_v2 = RUNTIME_CONTROL_V2_COMMAND.fullmatch(comment["body"])
    if runtime_control_v2 is not None:
        infra = runtime_control_v2.group(1)
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "a1-staging-runtime-control-v2", infra, None
    runtime_control = RUNTIME_CONTROL_COMMAND.fullmatch(comment["body"])
    if runtime_control is not None:
        infra = runtime_control.group(1)
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "a1-staging-runtime-control", infra, None
    runtime_dedicated = RUNTIME_DEDICATED_COMMAND.fullmatch(comment["body"])
    if runtime_dedicated is not None:
        infra = runtime_dedicated.group(1)
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "a1-staging-runtime-dedicated", infra, None
    runtime_rootless = RUNTIME_ROOTLESS_COMMAND.fullmatch(comment["body"])
    if runtime_rootless is not None:
        infra = runtime_rootless.group(1)
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "a1-staging-runtime-rootless", infra, None
    runtime_pilot = RUNTIME_PILOT_COMMAND.fullmatch(comment["body"])
    if runtime_pilot is not None:
        infra = runtime_pilot.group(1)
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "a1-staging-runtime-pilot", infra, None
    runtime_observe = RUNTIME_OBSERVE_COMMAND.fullmatch(comment["body"])
    if runtime_observe is not None:
        infra = runtime_observe.group(1)
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "a1-staging-runtime-observe", infra, None
    capacity = CAPACITY_COMMAND.fullmatch(comment["body"])
    if capacity is not None:
        mode, infra = capacity.groups()
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "a1-production-"+mode, infra, None
    consumer = CONSUMER_COMMAND.fullmatch(comment["body"])
    if consumer is not None:
        mode, project, infra, reader, source, digest = consumer.groups()
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "identity-consumer-"+mode, infra, (project, reader, source, digest)
    first_r2 = REGISTERED_R2_FIRST_COMMAND.fullmatch(comment["body"])
    if first_r2 is not None:
        project, infra, source, holding_sha, holding_request, release_id, dns_run = first_r2.groups()
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "backend-r2-first", infra, (project,source,holding_sha,holding_request,release_id,dns_run)
    bridge = BRIDGE_RELEASE_COMMAND.fullmatch(comment["body"])
    if bridge is not None:
        operation, infra, source = bridge.groups()
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), operation, infra, source
    release = REGISTERED_R2_RELEASE_COMMAND.fullmatch(comment["body"])
    if release is not None:
        mode, project, infra, source, release_id = release.groups()
        require(infra == env["GITHUB_SHA"] and ((mode=="plan")==(release_id=="-")))
        return issue_number, str(comment["id"]), "backend-r2-release", infra, (mode, project, source, release_id)
    browser = TACTICS_BROWSER_COMMAND.fullmatch(comment["body"])
    if browser is not None:
        infra, source, release=browser.groups()
        require(infra==env["GITHUB_SHA"])
        return issue_number,str(comment["id"]),"tactics-browser-verify",infra,(source,release)
    update = REGISTERED_R2_UPDATE_COMMAND.fullmatch(comment["body"])
    if update is not None:
        project, infra, source, previous = update.groups()
        require(infra == env["GITHUB_SHA"] and source != previous)
        return issue_number, str(comment["id"]), "backend-r2-update", infra, (project, source, previous)
    bucket = REGISTERED_R2_BUCKET_COMMAND.fullmatch(comment["body"])
    if bucket is not None:
        mode, project, infra = bucket.groups()
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "backend-r2-bucket", infra, (mode, project)
    edge_bind=REGISTERED_EDGE_BIND_COMMAND.fullmatch(comment["body"])
    if edge_bind is not None:
        project,infra,source,dns_run=edge_bind.groups()
        require(infra==env["GITHUB_SHA"])
        return issue_number,str(comment["id"]),"backend-edge-bind",infra,(project,source,dns_run)
    registered_control=REGISTERED_RELEASE_CONTROL_COMMAND.fullmatch(comment["body"])
    if registered_control is not None:
        infra,operation=registered_control.groups()
        require(infra==env["GITHUB_SHA"])
        # Exact lane-specific frontend identity is rechecked in the child
        # and the installed host operator, before any root command.
        return issue_number,str(comment["id"]),"a1-registered-release",infra,operation
    train=REGISTERED_TRAIN_COMMAND.fullmatch(comment["body"])
    if train is not None:
        mode,infra,lane,transaction,frontend=train.groups()
        require(infra==env["GITHUB_SHA"])
        return issue_number,str(comment["id"]),"a1-registered-train",infra,(mode,lane,transaction,frontend)
    root_sign=REGISTERED_ROOT_POLICY_SIGN_COMMAND.fullmatch(comment["body"])
    if root_sign is not None:
        infra,previous,old,new=root_sign.groups()
        require(infra==env["GITHUB_SHA"] and infra!=previous and old!=new)
        return issue_number,str(comment["id"]),"a1-registered-root-policy-sign",infra,(previous,old,new)
    budget=REGISTERED_BUDGET_COMMAND.fullmatch(comment["body"])
    if budget is not None:
        infra,lane,transaction=budget.groups()
        require(infra==env["GITHUB_SHA"])
        return issue_number,str(comment["id"]),"a1-registered-backup-budget",infra,(lane,transaction)
    auth=REGISTERED_AUTH_COMMAND.fullmatch(comment["body"])
    if auth is not None:
        infra,token=auth.groups()
        require(infra==env["GITHUB_SHA"])
        return issue_number,str(comment["id"]),"a1-registered-auth",infra,token
    recovery_dns = BACKEND_DNS_RECOVERY_COMMAND.fullmatch(comment["body"])
    if recovery_dns is not None:
        project, infra, source, first_run = recovery_dns.groups()
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "backend-dns-recover", infra, (project, source, first_run)
    dns = BACKEND_DNS_COMMAND.fullmatch(comment["body"])
    if dns is not None:
        project, infra, source, first_run = dns.groups()
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "backend-dns", infra, (project, source, first_run)
    first_observe = BACKEND_FIRST_OBSERVE_COMMAND.fullmatch(comment["body"])
    if first_observe is not None:
        project, infra, source, first_run = first_observe.groups()
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "backend-first-observe", infra, (project, source, first_run)
    first = BACKEND_FIRST_COMMAND.fullmatch(comment["body"])
    if first is not None:
        project, infra, source, prepared = first.groups()
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "backend-first", infra, (project, source, prepared)
    tunnel_inspect = BACKEND_TUNNEL_INSPECT_COMMAND.fullmatch(comment["body"])
    if tunnel_inspect is not None:
        project, infra, source = tunnel_inspect.groups()
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "backend-tunnel-inspect", infra, (project, source)
    prepare = BACKEND_PREPARE_COMMAND.fullmatch(comment["body"])
    if prepare is not None:
        project, infra, source = prepare.groups()
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "backend-prepare", infra, (project, source)
    mongo = BACKEND_MONGO_COMMAND.fullmatch(comment["body"])
    if mongo is not None:
        operation, project, infra, source = mongo.groups()
        require(infra == env["GITHUB_SHA"] and (operation != "backend-backup-inspect" or project == "tactical-shadowops"))
        return issue_number, str(comment["id"]), operation, infra, (project, source)
    backend = BACKEND_PLAN_COMMAND.fullmatch(comment["body"])
    if backend is not None:
        project, infra, source = backend.groups()
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "backend-plan", infra, (project, source)
    writer = LIFECYCLE_WRITER_COMMAND.fullmatch(comment["body"])
    if writer is not None:
        infra,reader,run,digest=writer.groups()
        require(infra==env["GITHUB_SHA"])
        return issue_number,str(comment["id"]),"identity-lifecycle-role-writer",infra,(reader,run,digest)
    plan = LIFECYCLE_PLAN_COMMAND.fullmatch(comment["body"])
    if plan is not None:
        mode, infra = plan.groups()
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "identity-lifecycle-role-"+mode, infra, None
    lifecycle = LIFECYCLE_COMMAND.fullmatch(comment["body"])
    if lifecycle is not None:
        mode, infra, reader = lifecycle.groups()
        require(infra == env["GITHUB_SHA"])
        return issue_number, str(comment["id"]), "identity-lifecycle-v3-"+mode, infra, reader
    match = COMMAND.fullmatch(comment["body"])
    require(match is not None)
    operation, infra, identity = match.groups()
    require(infra == env["GITHUB_SHA"])
    return issue_number, str(comment["id"]), operation, infra, identity


def gh(*args):
    # No shell, never print provider output (could include untrusted comment body).
    completed = subprocess.run(["gh", "api", *args], capture_output=True, check=True, timeout=30)
    return json.loads(completed.stdout) if completed.stdout.strip() else None


def has_train_context(env):
    return any(env.get(k,"") for k in ("TRAIN_MODE","TRAIN_TRANSACTION","TRAIN_FRONTEND_SHA","TRAIN_AUTH_CHALLENGE"))


def train_backend_read(url, limit, *, call=gh):
    """Use authenticated, exact read-only GitHub routes for hosted admission."""
    repo="evilsysadmin/tactical-shadowops"
    api="https://api.github.com/repos/"+repo+"/"
    raw="https://raw.githubusercontent.com/"+repo+"/"
    if url.startswith(api):
        route=url.removeprefix(api)
        require(re.fullmatch(r"(?:compare/[0-9a-f]{40}\.\.\.[0-9a-f]{40}\?per_page=1|git/trees/[0-9a-f]{40}\?recursive=1)",route))
        value=json.dumps(call("repos/"+repo+"/"+route),separators=(",",":")).encode()
    else:
        require(url.startswith(raw))
        match=re.fullmatch(r"([0-9a-f]{40})/(server/Dockerfile|\.github/workflows/api\.yml)",url.removeprefix(raw))
        require(match is not None)
        revision,path=match.groups()
        row=call("repos/"+repo+"/contents/"+path+"?ref="+revision)
        require(row.get("type")=="file" and row.get("path")==path and row.get("encoding")=="base64"
                and type(row.get("size")) is int and 0<row["size"]<=limit
                and isinstance(row.get("content"),str) and len(row["content"])<=limit*2)
        value=base64.b64decode(row["content"].replace("\n",""),validate=True)
        require(len(value)==row["size"])
    require(0<len(value)<=limit)
    return value


def train_frontend_compatible(older, newer, *, root=None, call=gh):
    """Use the reviewed immutable API closure, never a branch-name guess."""
    from a1_registered_release_adapter import tactical_backend_equivalent
    from project_registered_backend import target
    require(isinstance(older, str) and SHA.fullmatch(older)
            and isinstance(newer, str) and SHA.fullmatch(newer))
    if older != newer:
        require(tactical_backend_equivalent(target("tactical-shadowops", root or Path(__file__).resolve().parents[1]), older, newer,
                    get=lambda url,limit:train_backend_read(url,limit,call=call)))


def train_intent(env,comment,infra,call,*,now,root=None):
    """Fixed owner intent for a called stage, not a generic workflow grant."""
    from a1_release_gate import checked_transaction
    from a1_component_package import unique
    match=REGISTERED_TRAIN_COMMAND.fullmatch(comment["body"])
    require(match is not None and env.get("GITHUB_WORKFLOW_REF")==REGISTERED_TRAIN_REF)
    mode,source,lane,transaction,front=match.groups()
    require((mode,source,lane,transaction)==(env.get("TRAIN_MODE"),infra,"registered-tactical",
        env.get("TRAIN_TRANSACTION")))
    selected=env.get("TRAIN_FRONTEND_SHA", "")
    created=dt.datetime.fromisoformat(comment["created_at"].replace("Z","+00:00"))
    require(dt.timedelta(0)<=now-created<=dt.timedelta(hours=1))
    root=root or Path(__file__).resolve().parents[1]
    raw=(root/"config/a1-releases/registered-tactical.json").read_bytes()
    require(0<len(raw)<=4096)
    descriptor=json.loads(raw,object_pairs_hook=unique)
    require(set(descriptor)=={"schema","transaction"} and descriptor["schema"]==1)
    tx=checked_transaction(descriptor["transaction"])
    require(tx["id"]==transaction and tx["lane"]==lane)
    # The owner pins an immutable lower bound, not a forever-current frontend.
    # Each canary still proves its *exact* selected deployed source. If gameplay
    # advances while this train is running, admit only descendant revisions with
    # the same reviewed API input objects. Root independently checks the image.
    current=call("repos/evilsysadmin/tactical-shadowops/git/ref/heads/main")["object"]["sha"]
    train_frontend_compatible(front,selected,root=root,call=call)
    train_frontend_compatible(selected,current,root=root,call=call)
    return mode,tx,selected,created


def dispatch(event, env, now, call=gh):
    issue, request_id, operation, infra, identity = authorize(event, env, now)
    prefix = f"repos/{REPO}"
    current = call(f"{prefix}/issues/{issue}")
    comment = call(f"{prefix}/issues/comments/{request_id}")
    require(current["state"] == "open" and "pull_request" not in current and owner(current["user"]))
    require(comment["issue_url"] == f"https://api.github.com/{prefix}/issues/{issue}")
    require(comment["id"] == int(request_id) and owner(comment["user"]))
    require(comment["body"] == event["comment"]["body"] and comment["updated_at"] == event["comment"]["created_at"])
    require(call(f"{prefix}/git/ref/heads/main")["object"]["sha"] == infra)
    # A dispatch is attempted once. Ambiguous failures require inspection,
    # never a blind POST retry. The child verifies its own exact main SHA.
    fields = ["-f", "ref=main", "-f", f"inputs[request_id]={request_id}",
              "-f", f"inputs[infra_sha]={infra}"]
    if operation not in ("identity-image-build", "identity-upgrade", "pawn-presence-verify", "a1-production-capacity", "a1-production-candidate", "a1-production-load", "a1-staging-runtime-observe", "a1-staging-runtime-pilot", "a1-staging-runtime-rootless", "a1-staging-runtime-dedicated", "a1-staging-runtime-control", "a1-staging-runtime-control-v2", "a1-staging-component-status", "a1-staging-fleet-census", "a1-staging-backup-inventory", "a1-staging-backup-access", "a1-staging-backup-custody", "a1-staging-shared-gate-pilot", "identity-lifecycle-v3-verify", "identity-lifecycle-v3-refresh", "identity-lifecycle-v3-prepare", "identity-lifecycle-v3-stage-writer", "identity-lifecycle-v3-scope", "identity-lifecycle-v3-enable", "identity-lifecycle-role-plan", "identity-lifecycle-role-prepare", "identity-lifecycle-role-principals", "identity-lifecycle-role-writer", "backend-plan", "backend-mongo-prepare", "backend-backup-prepare", "backend-backup-inspect", "identity-consumer-inspect", "identity-consumer-reconcile", "backend-prepare", "backend-first", "backend-first-observe", "backend-tunnel-inspect", "backend-dns", "backend-dns-recover", "backend-edge-bind", "a1-registered-auth", "a1-registered-backup-budget", "a1-registered-root-policy-sign", "a1-registered-release", "a1-registered-train", "backend-r2-bucket", "backend-r2-release", "backend-r2-update", "tactics-browser-verify", "bridge-release", "bridge-release-audit", "backend-r2-first"):
        fields.extend(["-f", f"inputs[identity_sha]={identity}"])
    if operation == "identity-probe":
        target = WORKFLOW
    elif operation == "identity-image-build":
        target = IMAGE_BUILD_WORKFLOW
    elif operation == "invite-verify":
        target = INVITE_WORKFLOW
        fields.extend(["-f", "inputs[confirm]=VERIFY_STAGING_INVITATION"])
    elif operation == "pawn-presence-verify":
        target = PRESENCE_WORKFLOW
        fields.extend(["-f", f"inputs[identity_sha]={identity[0]}",
                       "-f", f"inputs[pawn_release]={identity[1]}",
                       "-f", "inputs[confirm]=VERIFY_PAWN_STAGING_PRESENCE"])
    elif operation == "a1-staging-backup-custody":
        target = BACKUP_CUSTODY_WORKFLOW
    elif operation in ("a1-staging-runtime-observe", "a1-staging-runtime-pilot", "a1-staging-runtime-rootless", "a1-staging-runtime-dedicated", "a1-staging-runtime-control", "a1-staging-runtime-control-v2", "a1-staging-component-status", "a1-staging-fleet-census", "a1-staging-backup-inventory", "a1-staging-backup-access", "a1-staging-shared-gate-pilot"):
        target = CAPACITY_WORKFLOW
        fields.extend(["-f", f"inputs[probe]={operation.removeprefix('a1-')}"])
    elif operation in ("a1-production-capacity", "a1-production-candidate", "a1-production-load"):
        target = CAPACITY_WORKFLOW
        fields.extend(["-f", f"inputs[probe]={operation.removeprefix('a1-')}"])
    elif operation in ("identity-consumer-inspect", "identity-consumer-reconcile"):
        target = CONSUMER_WORKFLOW
        fields.extend(["-f", f"inputs[mode]={operation.removeprefix('identity-consumer-')}"])
        for key, value in zip(("project", "reader_sha", "identity_sha", "identity_digest"), identity):
            fields.extend(["-f", f"inputs[{key}]={value}"])
        fields.extend(["-f", "inputs[confirm]=RECONCILE_REGISTERED_STAGING_CONSUMER"])
    elif operation == "backend-r2-first":
        target = REGISTERED_R2_FIRST_WORKFLOW
        for key,value in zip(("project","source_sha","holding_sha","holding_request_id","confirm_release","dns_run_id"),identity):
            fields.extend(["-f",f"inputs[{key}]={value}"])
        fields.extend(["-f","inputs[confirm]=PUBLISH_PRIVATE_R2_STAGING_FIRST"])
    elif operation in ("bridge-release", "bridge-release-audit"):
        target = BRIDGE_RELEASE_WORKFLOW
        fields.extend(["-f", f"inputs[action]={operation.removeprefix('bridge-')}", "-f", f"inputs[game_sha]={identity}"])
    elif operation == "backend-r2-release":
        target = REGISTERED_R2_RELEASE_WORKFLOW
        fields.extend(["-f", f"inputs[project]={identity[1]}",
                       "-f", f"inputs[operation]={identity[0]}",
                       "-f", f"inputs[source_sha]={identity[2]}",
                       "-f", f"inputs[confirm_release]={identity[3] if identity[0]=='upload' else ''}"])
    elif operation == "tactics-browser-verify":
        target = TACTICS_BROWSER_WORKFLOW
        fields.extend(["-f",f"inputs[source_sha]={identity[0]}","-f",f"inputs[release]={identity[1]}"])
    elif operation == "backend-r2-update":
        target = REGISTERED_R2_UPDATE_WORKFLOW
        for key,value in zip(("project","source_sha","previous_sha"),identity):
            fields.extend(["-f",f"inputs[{key}]={value}"])
        fields.extend(["-f","inputs[confirm]=UPDATE_PRIVATE_R2_STAGING"])
    elif operation == "backend-r2-bucket":
        target = REGISTERED_R2_BUCKET_WORKFLOW
        fields.extend(["-f", f"inputs[project]={identity[1]}",
                       "-f", f"inputs[operation]={identity[0]}",
                       "-f", "inputs[confirm_bucket]=tactics-staging-private" if identity[0]=="create" else "inputs[confirm_bucket]="])
    elif operation=="backend-edge-bind":
        target=REGISTERED_EDGE_BIND_WORKFLOW
        fields.extend(["-f","inputs[mode]=save-bind","-f",f"inputs[source_sha]={identity[1]}",
                       "-f",f"inputs[dns_run_id]={identity[2]}"])
    elif operation=="a1-registered-release":
        target=REGISTERED_RELEASE_CONTROL_WORKFLOW
        fields.extend(["-f",f"inputs[operation]={identity}"])
    elif operation=="a1-registered-train":
        target=REGISTERED_TRAIN_WORKFLOW
        fields.extend(["-f",f"inputs[mode]={identity[0]}","-f",f"inputs[lane]={identity[1]}",
                       "-f",f"inputs[transaction]={identity[2]}","-f",f"inputs[frontend_sha]={identity[3]}"])
    elif operation=="a1-registered-root-policy-sign":
        target=REGISTERED_ROOT_POLICY_SIGN_WORKFLOW
        fields.extend(["-f",f"inputs[previous_source]={identity[0]}","-f",f"inputs[previous_manifest]={identity[1]}","-f",f"inputs[candidate_manifest]={identity[2]}"])
    elif operation=="a1-registered-backup-budget":
        target=REGISTERED_BUDGET_WORKFLOW
        fields.extend(["-f",f"inputs[lane]={identity[0]}","-f",f"inputs[transaction]={identity[1]}"])
    elif operation=="a1-registered-auth":
        target=REGISTERED_AUTH_WORKFLOW
        fields.extend(["-f",f"inputs[challenge]={identity}"])
    elif operation in ("backend-dns", "backend-dns-recover"):
        target = BACKEND_DNS_WORKFLOW
        fields.extend(["-f", f"inputs[project]={identity[0]}",
                       "-f", f"inputs[source_sha]={identity[1]}",
                       "-f", f"inputs[first_run_id]={identity[2]}",
                       "-f", "inputs[confirm]=" + ("RECOVER_REGISTERED_STAGING_BACKEND_DNS" if operation == "backend-dns-recover" else "PUBLISH_REGISTERED_STAGING_BACKEND_DNS")])
    elif operation == "backend-first-observe":
        target = BACKEND_FIRST_WORKFLOW
        fields.extend(["-f", f"inputs[project]={identity[0]}",
                       "-f", f"inputs[source_sha]={identity[1]}",
                       "-f", f"inputs[first_run_id]={identity[2]}",
                       "-f", "inputs[confirm]=OBSERVE_REGISTERED_STAGING_BACKEND_FIRST"])
    elif operation == "backend-first":
        target = BACKEND_FIRST_WORKFLOW
        fields.extend(["-f", f"inputs[project]={identity[0]}",
                       "-f", f"inputs[source_sha]={identity[1]}",
                       "-f", f"inputs[prepare_run_id]={identity[2]}",
                       "-f", "inputs[confirm]=START_REGISTERED_STAGING_BACKEND_FIRST"])
    elif operation == "backend-tunnel-inspect":
        target = BACKEND_TUNNEL_INSPECT_WORKFLOW
        fields.extend(["-f", f"inputs[project]={identity[0]}",
                       "-f", f"inputs[source_sha]={identity[1]}",
                       "-f", "inputs[confirm]=INSPECT_REGISTERED_STAGING_TUNNEL"])
    elif operation == "backend-prepare":
        target = BACKEND_PREPARE_WORKFLOW
        fields.extend(["-f", f"inputs[project]={identity[0]}",
                       "-f", f"inputs[source_sha]={identity[1]}",
                       "-f", "inputs[confirm]=PREPARE_REGISTERED_STAGING_BACKEND"])
    elif operation in ("backend-mongo-prepare","backend-backup-prepare","backend-backup-inspect"):
        target = BACKEND_MONGO_WORKFLOW
        fields.extend(["-f", f"inputs[project]={identity[0]}",
                       "-f", f"inputs[source_sha]={identity[1]}",
                       "-f", "inputs[confirm]=" + ({"backend-backup-prepare":"CREATE_REGISTERED_STAGING_BACKUP_READER", "backend-backup-inspect":"OBSERVE_REGISTERED_STAGING_BACKUP_READER", "backend-mongo-prepare":"CREATE_REGISTERED_STAGING_MONGO_CANDIDATE"}[operation])])
    elif operation == "backend-plan":
        target = BACKEND_PLAN_WORKFLOW
        fields.extend(["-f", f"inputs[project]={identity[0]}",
                       "-f", f"inputs[source_sha]={identity[1]}",
                       "-f", "inputs[mode]=backend-plan",
                       "-f", "inputs[confirm]=OBSERVE_REGISTERED_STAGING_BACKEND"])
    elif operation == "identity-lifecycle-role-writer":
        target=LIFECYCLE_PLAN_WORKFLOW
        fields.extend(["-f",f"inputs[reader_sha]={identity[0]}","-f",f"inputs[evidence_run]={identity[1]}",
                       "-f",f"inputs[backup_sha256]={identity[2]}","-f","inputs[confirm]=CREATE_STAGING_LIFECYCLE_WRITER"])
    elif operation in ("identity-lifecycle-role-plan", "identity-lifecycle-role-prepare", "identity-lifecycle-role-principals"):
        target = LIFECYCLE_PLAN_WORKFLOW
        confirmation = {"identity-lifecycle-role-plan":"OBSERVE_STAGING_LIFECYCLE_ROLES",
                        "identity-lifecycle-role-prepare":"CREATE_STAGING_LIFECYCLE_ROLE_DEFINITIONS",
                        "identity-lifecycle-role-principals":"CREATE_STAGING_LIFECYCLE_CANDIDATE_PRINCIPALS"}[operation]
        fields.extend(["-f", "inputs[confirm]="+confirmation])
    elif operation in ("identity-lifecycle-v3-verify", "identity-lifecycle-v3-refresh", "identity-lifecycle-v3-prepare", "identity-lifecycle-v3-stage-writer", "identity-lifecycle-v3-scope", "identity-lifecycle-v3-enable"):
        target = LIFECYCLE_WORKFLOW
        fields.extend(["-f", f"inputs[reader_sha]={identity}", "-f", f"inputs[mode]={operation.removeprefix('identity-lifecycle-v3-')}",
                       "-f", "inputs[confirm]=COLLECT_STAGING_LIFECYCLE_V3_EVIDENCE"])
    elif operation == "identity-upgrade":
        target = UPGRADE_WORKFLOW
        for key, value in zip(("old_sha", "old_digest", "new_sha", "new_digest"), identity):
            fields.extend(["-f", f"inputs[{key}]={value}"])
        fields.extend(["-f", "inputs[confirm]=UPGRADE_REGISTERED_STAGING_IMAGE"])
    else:
        raise Blocked("unknown fixed operation")
    call("--method", "POST", f"{prefix}/actions/workflows/{target}/dispatches", *fields)
    return f"STAGING_DISPATCH_ACCEPTED request_id={request_id} infra_sha={infra}"


def admit_exact_main_owner_request(env, now, call=gh, *, operation):
    """Only a reviewed, fixed, exact-main owner request; no arbitrary operation."""
    require(operation in ("identity-image-build", "a1-staging-runtime-observe", "a1-staging-runtime-pilot", "a1-staging-runtime-rootless", "a1-staging-runtime-dedicated", "a1-staging-runtime-control", "a1-staging-runtime-control-v2", "a1-staging-component-status", "a1-staging-fleet-census", "a1-staging-backup-inventory", "a1-staging-backup-access", "a1-staging-backup-custody", "a1-staging-shared-gate-pilot"))
    check_context(env, "workflow_dispatch")
    request, issue, infra = (env.get(key, "") for key in ("REQUEST_ID", "DISPATCH_ISSUE", "INFRA_SHA"))
    require(NUMBER.fullmatch(request) and NUMBER.fullmatch(issue) and infra == env["GITHUB_SHA"])
    require(env.get("GITHUB_ACTOR") == "github-actions[bot]" and
            env.get("GITHUB_TRIGGERING_ACTOR") == "github-actions[bot]")
    prefix = f"repos/{REPO}"
    current = call(f"{prefix}/issues/{issue}")
    comment = call(f"{prefix}/issues/comments/{request}")
    require(current["state"] == "open" and "pull_request" not in current
            and str(current["number"]) == issue and owner(current["user"])
            and current["author_association"] == "OWNER")
    require(comment["id"] == int(request) and owner(comment["user"])
            and comment["author_association"] == "OWNER"
            and comment["issue_url"] == f"https://api.github.com/{prefix}/issues/{issue}"
            and comment["created_at"] == comment["updated_at"])
    require(comment["body"] == f"/shadowops staging {operation} {infra}")
    created = dt.datetime.fromisoformat(comment["created_at"].replace("Z", "+00:00"))
    require(dt.timedelta(0) <= now-created <= dt.timedelta(hours=2))
    require(call(f"{prefix}/git/ref/heads/main")["object"]["sha"] == infra)
    return request, infra


def admit_image_build(env, now, call=gh):
    request, infra = admit_exact_main_owner_request(env, now, call, operation="identity-image-build")
    return f"STAGING_DISPATCH_IDENTITY_BUILD_ADMITTED request_id={request} infra_sha={infra}"


def admit_runtime_observe(env, now, call=gh):
    request, infra = admit_exact_main_owner_request(env, now, call, operation="a1-staging-runtime-observe")
    return f"STAGING_DISPATCH_A1_RUNTIME_OBSERVE_ADMITTED request_id={request} infra_sha={infra}"


def admit_runtime_control(env, now, call=gh):
    request, infra = admit_exact_main_owner_request(env, now, call, operation="a1-staging-runtime-control")
    return f"STAGING_DISPATCH_A1_RUNTIME_CONTROL_ADMITTED request_id={request} infra_sha={infra}"


def admit_runtime_dedicated(env, now, call=gh):
    request, infra = admit_exact_main_owner_request(env, now, call, operation="a1-staging-runtime-dedicated")
    return f"STAGING_DISPATCH_A1_RUNTIME_DEDICATED_ADMITTED request_id={request} infra_sha={infra}"


def admit_runtime_rootless(env, now, call=gh):
    request, infra = admit_exact_main_owner_request(env, now, call, operation="a1-staging-runtime-rootless")
    return f"STAGING_DISPATCH_A1_RUNTIME_ROOTLESS_ADMITTED request_id={request} infra_sha={infra}"


def admit_runtime_pilot(env, now, call=gh):
    request, infra = admit_exact_main_owner_request(env, now, call, operation="a1-staging-runtime-pilot")
    return f"STAGING_DISPATCH_A1_RUNTIME_PILOT_ADMITTED request_id={request} infra_sha={infra}"


def admit_registered_r2_bucket(env, now, call=gh):
    """Fixed Tactics bucket operation; preserve existing manual project paths."""
    check_context(env, "workflow_dispatch")
    request, issue, infra, project, mode, confirm=(env.get(key,"") for key in
        ("REQUEST_ID","DISPATCH_ISSUE","INFRA_SHA","PROJECT","OPERATION","CONFIRM_BUCKET"))
    require(NUMBER.fullmatch(request) and NUMBER.fullmatch(issue) and infra==env["GITHUB_SHA"]
        and project=="tactics-of-matthias" and mode in ("inventory","create")
        and confirm==("tactics-staging-private" if mode=="create" else "")
        and env.get("GITHUB_ACTOR")==env.get("GITHUB_TRIGGERING_ACTOR")=="github-actions[bot]")
    prefix=f"repos/{REPO}";current=call(f"{prefix}/issues/{issue}");comment=call(f"{prefix}/issues/comments/{request}")
    require(current["state"]=="open" and "pull_request" not in current and str(current["number"])==issue
        and owner(current["user"]) and current["author_association"]=="OWNER")
    require(comment["id"]==int(request) and comment["issue_url"]==f"https://api.github.com/{prefix}/issues/{issue}"
        and owner(comment["user"]) and comment["author_association"]=="OWNER"
        and comment["created_at"]==comment["updated_at"]
        and comment["body"]==f"/shadowops staging backend-r2-bucket {mode} {project} {infra}")
    created=dt.datetime.fromisoformat(comment["created_at"].replace("Z","+00:00"))
    require(dt.timedelta(0)<=now-created<=dt.timedelta(hours=2))
    require(call(f"{prefix}/git/ref/heads/main")["object"]["sha"]==infra)
    return True


def admit_registered_r2_release(env, now, call=gh):
    """Fixed source revision and exact upload line; no arbitrary release paths."""
    check_context(env, "workflow_dispatch")
    request, issue, infra, project, mode, source, confirm=(env.get(key,"") for key in
        ("REQUEST_ID","DISPATCH_ISSUE","INFRA_SHA","PROJECT","OPERATION","SOURCE_SHA","CONFIRM_RELEASE"))
    require(NUMBER.fullmatch(request) and NUMBER.fullmatch(issue) and infra==env["GITHUB_SHA"]
        and project=="tactics-of-matthias" and mode in ("plan","upload") and SHA.fullmatch(source)
        and ((mode=="plan" and confirm=="") or (mode=="upload" and re.fullmatch(r"releases/[a-f0-9]{16}",confirm)))
        and env.get("GITHUB_ACTOR")==env.get("GITHUB_TRIGGERING_ACTOR")=="github-actions[bot]")
    return admit_tactics_release_request(request, issue, infra, project, source,
        f"/shadowops staging backend-r2-release {mode} {project} {infra} {source} {confirm or '-'}", now, call)


def admit_registered_r2_update(env, now, call=gh):
    """Only an exact newer Tactics source, predecessor and owner request."""
    check_context(env, "workflow_dispatch")
    request, issue, infra, project, source, previous = (env.get(k,"") for k in
        ("REQUEST_ID","DISPATCH_ISSUE","INFRA_SHA","PROJECT","SOURCE_SHA","PREVIOUS_SHA"))
    require(NUMBER.fullmatch(request) and NUMBER.fullmatch(issue) and infra==env["GITHUB_SHA"]
        and env.get("REVIEWED_INFRA_SHA")==infra and project=="tactics-of-matthias"
        and SHA.fullmatch(source) and SHA.fullmatch(previous) and source!=previous
        and env.get("PRIVATE_R2_UPDATE_CONFIRM")=="UPDATE_PRIVATE_R2_STAGING"
        and env.get("GITHUB_ACTOR")==env.get("GITHUB_TRIGGERING_ACTOR")=="github-actions[bot]")
    return admit_tactics_release_request(request, issue, infra, project, source,
        f"/shadowops staging backend-r2-update {project} {infra} {source} {previous}", now, call)


def admit_tactics_browser(env, now, call=gh):
    check_context(env,"workflow_dispatch")
    request,issue,infra,source,release=(env.get(k,"") for k in
        ("REQUEST_ID","DISPATCH_ISSUE","INFRA_SHA","TACTICS_SOURCE_SHA","TACTICS_RELEASE"))
    require(NUMBER.fullmatch(request) and NUMBER.fullmatch(issue) and infra==env["GITHUB_SHA"]
        and SHA.fullmatch(source) and re.fullmatch(r"[a-f0-9]{16}",release)
        and env.get("GITHUB_ACTOR")==env.get("GITHUB_TRIGGERING_ACTOR")=="github-actions[bot]")
    return admit_tactics_release_request(request,issue,infra,"tactics-of-matthias",source,
        f"/shadowops staging tactics-browser-verify {infra} {source} {release}",now,call,readonly_browser=True)


def tactics_readonly_frontend_ancestor(source, current, call):
    """Only browser observation: the published frontend may precede Go-only edits.

    The browser independently verifies the exact protected source/release and
    existing checkpoint. No publisher, upload, signer or runtime mutation
    accepts an older source via this predicate.
    """
    require(SHA.fullmatch(source) and SHA.fullmatch(current) and source != current)
    evidence=call(f"repos/evilsysadmin/tactics-of-matthias/compare/{source}...{current}")
    files=evidence.get("files");commits=evidence.get("commits")
    count=evidence.get("total_commits")
    require(evidence.get("status")=="ahead" and evidence.get("behind_by")==0
        and type(count) is int and 0<count<=100 and evidence.get("ahead_by")==count
        and evidence.get("base_commit",{}).get("sha")==source
        and evidence.get("merge_base_commit",{}).get("sha")==source
        and isinstance(commits,list) and len(commits)==count and commits[-1].get("sha")==current
        and isinstance(files,list) and 0<len(files)<300)
    # The Vite build never reads Go files; do not extend to JSON/content,
    # workflows, any rename, newly added paths or other mixed revisions.
    require(all(isinstance(f,dict) and f.get("status")=="modified"
        and isinstance(f.get("filename"),str)
        and re.fullmatch(r"api/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.go",f["filename"])
        and not f.get("previous_filename") for f in files))
    return True


def admit_tactics_release_request(request, issue, infra, project, source, body, now, call, *, readonly_browser=False):
    """Shared exact owner and public source identity; only read-only browser may observe compatible older frontend."""
    prefix=f"repos/{REPO}";current=call(f"{prefix}/issues/{issue}");comment=call(f"{prefix}/issues/comments/{request}")
    require(current["state"]=="open" and "pull_request" not in current and str(current["number"])==issue
        and owner(current["user"]) and current["author_association"]=="OWNER")
    require(comment["id"]==int(request) and comment["issue_url"]==f"https://api.github.com/{prefix}/issues/{issue}"
        and owner(comment["user"]) and comment["author_association"]=="OWNER"
        and comment["created_at"]==comment["updated_at"]
        and comment["body"]==body)
    created=dt.datetime.fromisoformat(comment["created_at"].replace("Z","+00:00"))
    require(dt.timedelta(0)<=now-created<=dt.timedelta(hours=2))
    require(call(f"{prefix}/git/ref/heads/main")["object"]["sha"]==infra)
    repo=call("repos/evilsysadmin/tactics-of-matthias")
    from project_registered_backend import target
    require(repo.get("id")==target(project)["source_repository_id"] and repo.get("full_name")=="evilsysadmin/tactics-of-matthias"
        and repo.get("private") is False and repo.get("default_branch")=="main")
    current=call("repos/evilsysadmin/tactics-of-matthias/git/ref/heads/main")["object"]["sha"]
    require(current==source or (readonly_browser and tactics_readonly_frontend_ancestor(source,current,call)))
    return True


def admit_bridge_release(env, now, call=gh, *, audit=False):
    """Owner-initiated existing Bridge staging release; no provision or production."""
    check_context(env, "workflow_dispatch")
    request, issue, infra, source = (env.get(key, "") for key in
        ("REQUEST_ID", "DISPATCH_ISSUE", "INFRA_SHA", "SOURCE_SHA"))
    require(NUMBER.fullmatch(request) and NUMBER.fullmatch(issue) and infra == env["GITHUB_SHA"]
        and SHA.fullmatch(source) and env.get("GITHUB_ACTOR") == env.get("GITHUB_TRIGGERING_ACTOR") == "github-actions[bot]")
    prefix = f"repos/{REPO}"
    current = call(f"{prefix}/issues/{issue}")
    comment = call(f"{prefix}/issues/comments/{request}")
    require(current["state"] == "open" and "pull_request" not in current and str(current["number"]) == issue
        and owner(current["user"]) and current["author_association"] == "OWNER")
    require(comment["id"] == int(request) and comment["issue_url"] == f"https://api.github.com/{prefix}/issues/{issue}"
        and owner(comment["user"]) and comment["author_association"] == "OWNER"
        and comment["created_at"] == comment["updated_at"]
        and comment["body"] == f"/shadowops staging {'bridge-release-audit' if audit else 'bridge-release'} {infra} {source}")
    created = dt.datetime.fromisoformat(comment["created_at"].replace("Z", "+00:00"))
    require(dt.timedelta(0) <= now-created <= dt.timedelta(hours=2))
    require(call(f"{prefix}/git/ref/heads/main")["object"]["sha"] == infra)
    repo = call(f"repos/{BRIDGE_SOURCE}")
    require(repo.get("id") == BRIDGE_SOURCE_ID and repo.get("full_name") == BRIDGE_SOURCE
        and repo.get("private") is False and repo.get("default_branch") == "main"
        and call(f"repos/{BRIDGE_SOURCE}/git/ref/heads/main")["object"]["sha"] == source)
    return True


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def identity_release():
    req = urllib.request.Request("https://id-staging.shadowops.dpdns.org/api/identity/release",
                                 headers={"Cache-Control": "no-cache", "Accept": "application/json",
                                          "User-Agent": "ShadowOps-Portal-Synthetic-Receipt/1"}, method="GET")
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=10) as response:
        require(response.status == 200)
        body = response.read(4097)
        require(len(body) <= 4096)
        return json.loads(body)


def probe(env, read=identity_release):
    check_context(env, "workflow_dispatch")
    request_id, infra, identity = (env.get(key, "") for key in ("REQUEST_ID", "INFRA_SHA", "IDENTITY_SHA"))
    require(NUMBER.fullmatch(request_id) and SHA.fullmatch(infra) and SHA.fullmatch(identity))
    require(infra == env["GITHUB_SHA"])
    require(read() == {"service": "shadowops-identity", "environment": "staging", "source_sha": identity})
    return f"STAGING_DISPATCH_PROBE_OK request_id={request_id} infra_sha={infra} identity_sha={identity}"


def main():
    try:
        if sys.argv[1:] == ["dispatch"]:
            with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as file:
                event = json.load(file)
            print(dispatch(event, os.environ, dt.datetime.now(dt.timezone.utc)))
        elif sys.argv[1:] == ["tactics-browser-admission"]:
            require(admit_tactics_browser(os.environ,dt.datetime.now(dt.timezone.utc)))
            print("TACTICS_BROWSER_OWNER_ADMITTED")
        elif sys.argv[1:] == ["bridge-release-audit-admission"]:
            require(admit_bridge_release(os.environ, dt.datetime.now(dt.timezone.utc), audit=True))
            print("BRIDGE_RELEASE_AUDIT_OWNER_ADMITTED")
        elif sys.argv[1:] == ["bridge-release-admission"]:
            require(admit_bridge_release(os.environ, dt.datetime.now(dt.timezone.utc)))
            print("BRIDGE_RELEASE_OWNER_ADMITTED")
        elif sys.argv[1:] == ["registered-r2-release-admission"]:
            require(admit_registered_r2_release(os.environ,dt.datetime.now(dt.timezone.utc)))
            print("REGISTERED_R2_RELEASE_OWNER_ADMITTED")
        elif sys.argv[1:] == ["registered-r2-bucket-admission"]:
            require(admit_registered_r2_bucket(os.environ,dt.datetime.now(dt.timezone.utc)))
            print("REGISTERED_R2_BUCKET_OWNER_ADMITTED")
        elif sys.argv[1:] == ["shared-gate-pilot-admission"]:
            request,infra=admit_exact_main_owner_request(os.environ,dt.datetime.now(dt.timezone.utc),operation="a1-staging-shared-gate-pilot")
            print("A1_SHARED_GATE_PILOT_OWNER_ADMITTED request_id="+request+" infra_sha="+infra)
        elif sys.argv[1:] == ["fleet-census-admission"]:
            request,infra=admit_exact_main_owner_request(os.environ,dt.datetime.now(dt.timezone.utc),operation="a1-staging-fleet-census")
            print("A1_FLEET_CENSUS_OWNER_ADMITTED request_id="+request+" infra_sha="+infra)
        elif sys.argv[1:] == ["component-status-admission"]:
            request,infra=admit_exact_main_owner_request(os.environ,dt.datetime.now(dt.timezone.utc),operation="a1-staging-component-status")
            print("A1_COMPONENT_STATUS_OWNER_ADMITTED request_id="+request+" infra_sha="+infra)
        elif sys.argv[1:] == ["runtime-control-v2-admission"]:
            request,infra=admit_exact_main_owner_request(os.environ,dt.datetime.now(dt.timezone.utc),operation="a1-staging-runtime-control-v2")
            print("A1_RUNTIME_CONTROL_V2_OWNER_ADMITTED request_id="+request+" infra_sha="+infra)
        elif sys.argv[1:] == ["runtime-control-admission"]:
            print(admit_runtime_control(os.environ, dt.datetime.now(dt.timezone.utc)))
        elif sys.argv[1:] == ["runtime-dedicated-admission"]:
            print(admit_runtime_dedicated(os.environ, dt.datetime.now(dt.timezone.utc)))
        elif sys.argv[1:] == ["runtime-rootless-admission"]:
            print(admit_runtime_rootless(os.environ, dt.datetime.now(dt.timezone.utc)))
        elif sys.argv[1:] == ["runtime-pilot-admission"]:
            print(admit_runtime_pilot(os.environ, dt.datetime.now(dt.timezone.utc)))
        elif sys.argv[1:] == ["runtime-observe-admission"]:
            print(admit_runtime_observe(os.environ, dt.datetime.now(dt.timezone.utc)))
        elif sys.argv[1:] == ["image-build-admission"]:
            print(admit_image_build(os.environ, dt.datetime.now(dt.timezone.utc)))
        elif sys.argv[1:] == ["probe"]:
            print(probe(os.environ))
        else:
            raise Blocked("unknown mode")
        return 0
    except Exception:
        print("STAGING_DISPATCH_BLOCKED: contract, stale request or transport; inspect before retry", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
