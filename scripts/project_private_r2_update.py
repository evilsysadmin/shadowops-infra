"""Protected-to-protected private R2 staging update. No binding/DNS writes.

The runtime comes from an admitted immutable export. Create-only R2 upload
happens before one Worker-only Pages deploy. Previous runtime/deployment are
retained. A failed or ambiguous operation has no automatic mutation retry.
"""
import datetime as dt
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time

import project_private_r2_first_publish as first
import project_onboarding as onboarding
import project_pages_inventory as pages
import project_pages_publish as publisher
import project_private_r2 as private_r2
import project_private_r2_package as package
import project_private_r2_publish as objects
import project_private_r2_retention as retention
import project_private_r2_worker as worker
import project_registered_first_publish as registered_first
import project_registered_holding as holding
import project_registered_identity as identity
import project_registered_pages_provision as provision
import project_release_admission as admission
import project_staging_protection as protection
import tactical_infra_revision as infra
import project_tactics_private_r2_admission as tactics
import staging_dispatch as dispatch

CONFIRM = "UPDATE_PRIVATE_R2_STAGING"
TAG = re.compile(r"shadowops-private-r2-v1:[a-f0-9]{64}\Z")
Blocked = first.PublicationBlocked


def require_context(env, *, previous_required=True):
    expected = {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REPOSITORY": first.evidence.REPO,
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_RUN_ATTEMPT": "1", "PRIVATE_R2_UPDATE_CONFIRM": CONFIRM,
                "REGISTERED_PAGES_APPLY_ENABLED": "enabled"}
    if any(env.get(k) != v for k, v in expected.items()):
        raise Blocked("Explicit private staging update context required")
    project=env.get("PROJECT")
    if project == "shadowops-black-protocol":
        if env.get("GITHUB_ACTOR") != "evilsysadmin":
            raise Blocked("Explicit Black Protocol owner required")
    elif project == tactics.PROJECT:
        if (env.get("GITHUB_ACTOR") != "github-actions[bot]"
                or env.get("GITHUB_TRIGGERING_ACTOR") != "github-actions[bot]"
                or env.get("INFRA_SHA") != env.get("GITHUB_SHA")
                or not admission.SHA.fullmatch(env.get("PREVIOUS_SHA",""))):
            raise Blocked("Exact owner-dispatched Tactics update required")
    else:
        raise Blocked("Unknown staging update project")
    sha = env.get("GITHUB_SHA", "")
    if not admission.SHA.fullmatch(sha) or env.get("REVIEWED_INFRA_SHA") != sha:
        raise Blocked("Exact Infra revision required")
    for key in ("SOURCE_SHA", "PREVIOUS_SHA") if previous_required else ("SOURCE_SHA",):
        if not admission.SHA.fullmatch(env.get(key, "")):
            raise Blocked("Exact current and intended source required")
    if env.get("PREVIOUS_SHA") == env["SOURCE_SHA"]:
        raise Blocked("A distinct newer source is required")
    creds = [env.get(k, "") for k in ("CLOUDFLARE_INVENTORY_READ_TOKEN",
                                      "PAGES_DEPLOY_TOKEN", "PAGES_PROVISION_TOKEN")]
    if not all(creds) or creds[0] in creds[1:]:
        raise Blocked("The inventory credential must exist apart from the writer")


def require_forward(reader, policy, previous, candidate):
    if (not admission.SHA.fullmatch(previous) or not admission.SHA.fullmatch(candidate)
            or previous == candidate):
        raise Blocked("Distinct immutable source revisions required")
    data = reader.get(f"/repos/{policy.repository}/compare/{previous}...{candidate}?per_page=1")
    if (not isinstance(data, dict) or data.get("status") != "ahead"
            or type(data.get("ahead_by")) is not int or data["ahead_by"] < 1
            or type(data.get("behind_by")) is not int or data["behind_by"] != 0
            or (data.get("base_commit") or {}).get("sha") != previous
            or (data.get("merge_base_commit") or {}).get("sha") != previous):
        raise Blocked("Candidate is not a strict descendant of deployed source")


def resolve_previous(env, policy, *, reader, live_sha):
    """A push signal cannot know what is live, so read it when it names nothing.

    Returns (env, None) to publish, or (env, reason) when there is nothing to do:
    the candidate is already live, or live has moved past it. Anything else,
    divergence included, is left for require_forward to refuse.
    """
    if env.get("PREVIOUS_SHA"):
        return env, None
    require_context(env, previous_required=False)
    live, sha = live_sha(), env["SOURCE_SHA"]
    if not isinstance(live, str) or not admission.SHA.fullmatch(live):
        raise Blocked("Live source unavailable")
    if live == sha:
        return env, "already-live"
    data = reader.get(f"/repos/{policy.repository}/compare/{sha}...{live}?per_page=1")
    if isinstance(data, dict) and data.get("status") == "ahead" and data.get("behind_by") == 0:
        return env, "superseded"
    return {**env, "PREVIOUS_SHA": live}, None


def protected_snapshot(project, client, *, root=onboarding.ROOT, expected_latest=None):
    target, host = provision._locked_target(project, root)
    state, snap = pages._inspect(client, project_name=target, hostname=host)
    if first.registered_state(state) != provision.OWNED:
        raise Blocked("Exact canonical domain ownership required")
    _, checked = holding.inventory(project, client, root=root, empty=False, allow_routing=True,
                                   bound=True, private_r2_bound=True)
    if snap.get("canonical_deployment") != checked.get("canonical_deployment"):
        raise Blocked("Canonical identity changed during inventory")
    deployment = checked.get("canonical_deployment")
    pair = pages.canonical_identity(deployment)
    latest = checked.get("latest_deployment")
    if not isinstance(latest, dict):
        raise Blocked("Latest deployment unavailable")
    if latest.get("id") != pair[1]:
        # Only the just-uploaded receipt can appear in latest while the
        # canonical pointer is converging. Never accept unknown previews.
        metadata = (latest.get("deployment_trigger") or {}).get("metadata") or {}
        if (expected_latest is None or latest.get("environment") != "production"
                or metadata.get("branch") != "main" or metadata.get("commit_dirty") is not False
                or (metadata.get("commit_hash"), metadata.get("commit_message")) != expected_latest):
            raise Blocked("Unexpected concurrent deployment")
    tag = deployment["deployment_trigger"]["metadata"].get("commit_message")
    if not isinstance(tag, str) or not TAG.fullmatch(tag):
        raise Blocked("Canonical release not a reviewed private R2 Worker")
    return checked, pair, tag


def update(project, prior_sha, sha, candidate, edge, *, client, bucket, s3, fence, env,
           root=onboarding.ROOT, ready=registered_first.identity_ready,
           observe=first.guest_verified, prepare=objects.admitted_candidate,
           upload=publisher._run_plan, store_objects=objects.publish, sleep=time.sleep,
           snapshot=protected_snapshot, retire=retention.retire,
           guest_api=tactics.guest_frontend_api, backend_probe=tactics.dns.probe):
    require_context(env)
    if (project, prior_sha, sha) != (env["PROJECT"], env["PREVIOUS_SHA"], env["SOURCE_SHA"]):
        raise Blocked("Inputs differ from reviewed dispatch")
    spec = private_r2.target(project, root=root)
    if (client.account != bucket.account or client.account != env.get("CLOUDFLARE_ACCOUNT_ID")
            or bucket.bucket != spec["bucket"]):
        raise Blocked("Private account or bucket differs")
    policy = identity.ConsumerPolicy(project, root=root)
    target, host = provision._locked_target(project, root)
    fence()
    ready(policy)
    prior, pair, previous_tag = snapshot(project, client, root=root)
    if pair[0] != prior_sha:
        raise Blocked("Expected previous source is no longer live")
    prior_aliases = protection.alias_hosts(prior, target)
    # Every name the profile can deliver must be denied anonymously, including
    # paths absent from the previous package. No credential or R2 object read.
    paths = package.CONTENT_TYPES if project != tactics.PROJECT else ("index.html",)
    if not observe(prior, target, host, paths, prior_aliases):
        raise Blocked("Previous canonical guest protection not proven")
    if project == tactics.PROJECT and not (backend_probe(tactics.ORIGIN) and guest_api()):
        raise Blocked("Tactics backend or protected relay guest denial unverified")
    print("PRIVATE_R2_UPDATE_PRIOR source_sha=" + pair[0] + " deployment_id=" + pair[1], flush=True)

    def pin():
        current, current_pair, current_tag = snapshot(project, client, root=root)
        pages.require_same_canonical_identity(pair, current_pair)
        if current_tag != previous_tag:
            raise Blocked("Previous deployment tag changed")
        return current

    manifest, receipt = prepare(project, sha, candidate, token=env.get("SOURCE_READ_TOKEN", ""), root=root)
    manifest, entries = objects.entries_for(project, candidate, sha, root=root)
    objects.require_receipt(manifest, receipt)
    worker.package_worker(project, candidate, edge, root=root)
    plan = first.plan_worker(project, candidate, edge, sha, root=root)
    fence()
    pin()
    # Vite has no legacy Godot live-source retirement marker. Keep all
    # Tactics generations; the create-only uploader already bounds capacity.
    retired = [] if project == tactics.PROJECT else retire(s3, bucket, manifest, entries, prior_sha, guard=lambda: (fence(), pin()))
    if retired:
        print("PRIVATE_R2_UPDATE_RETIRED releases=" + ",".join(retired), flush=True)
    print("PRIVATE_R2_UPDATE_PHASE create-only-objects", flush=True)
    store_objects(s3, bucket, manifest, entries)
    first.verify_objects(s3, bucket, manifest, entries)
    pin()
    ready(policy)
    fence()
    if first.plan_worker(project, candidate, edge, sha, root=root) != plan:
        raise Blocked("Compiled Worker changed before upload")
    print("PRIVATE_R2_UPDATE_PHASE upload-worker-once", flush=True)
    upload(plan, {**env, "CLOUDFLARE_API_TOKEN": env["PAGES_DEPLOY_TOKEN"]})
    # An ambiguous upload never retries. Await exact protected canonical receipt;
    # caller has previous deployment ID and its immutable objects remain.
    for attempt in range(10):
        current, current_pair, current_tag = snapshot(project, client, root=root, expected_latest=(sha, plan["tag"]))
        if current_pair[0] == sha:
            if (current_tag != plan["tag"] or current_pair[1] == pair[1]
                    or current["latest_deployment"]["id"] != current_pair[1]):
                raise Blocked("New canonical composite differs")
            if observe(current, target, host, manifest["files"], prior_aliases):
                if project == tactics.PROJECT and not (backend_probe(tactics.ORIGIN) and guest_api()):
                    raise Blocked("Tactics backend or protected relay guest denial unverified")
                objects.require_private(bucket)
                ready(policy)
                return {"project": project, "source_sha": sha, "release": manifest["release"],
                        "deployment_id": current_pair[1], "previous_deployment_id": pair[1],
                        "deployment": "canonical-and-guest-denial-observed",
                        "authenticated_gameplay": "not-verified"}
        elif current_pair != pair:
            raise Blocked("Unexpected canonical deployment after upload")
        if attempt != 9:
            sleep(10)
    raise Blocked("Publication unverified; inspect before retry or rollback")


def main():
    env = os.environ
    try:
        require_context(env, previous_required=bool(env.get("PREVIOUS_SHA")))
        project = env["PROJECT"]
        if project == tactics.PROJECT:
            if not dispatch.admit_registered_r2_update(env, dt.datetime.now(dt.timezone.utc)):
                raise Blocked("Tactics owner request not admitted")
        spec = private_r2.target(project)
        policy, private = onboarding.release_registration(project)
        source = admission.GithubEvidenceReader(policy, env.get("SOURCE_READ_TOKEN", ""), private=private)
        client = pages.CloudflareClient({"CLOUDFLARE_ACCOUNT_ID": env["CLOUDFLARE_ACCOUNT_ID"],
                                         "CLOUDFLARE_API_TOKEN": env["CLOUDFLARE_INVENTORY_READ_TOKEN"]})
        env, nothing_to_do = resolve_previous(
            env, policy, reader=source, live_sha=lambda: protected_snapshot(project, client)[1][0])
        if nothing_to_do:
            print("PRIVATE_R2_UPDATE_NOOP reason=" + nothing_to_do + " source_sha=" + env["SOURCE_SHA"])
            return 0
        expected = admission.admit(source, env["SOURCE_SHA"], policy, allow_ancestor=project != tactics.PROJECT)
        def fence():
            if infra.head(infra.read_api) != env["REVIEWED_INFRA_SHA"]:
                raise Blocked("Infra main advanced")
            if admission.admit(source, env["SOURCE_SHA"], policy, allow_ancestor=project != tactics.PROJECT) != expected:
                raise Blocked("Source evidence changed")
            require_forward(source, policy, env["PREVIOUS_SHA"], env["SOURCE_SHA"])
        bucket = private_r2.Client(env, spec["bucket"])
        with tempfile.TemporaryDirectory(prefix="private-r2-update-", dir=env["RUNNER_TEMP"]) as directory:
            result = update(project, env["PREVIOUS_SHA"], env["SOURCE_SHA"], Path(directory)/"candidate",
                            Path(directory)/"edge", client=client, bucket=bucket, s3=objects.s3_client(env),
                            fence=fence, env=env)
        print("PRIVATE_R2_UPDATED " + json.dumps(result, sort_keys=True))
        return 0
    except (Blocked, objects.PublishError) as exc:
        # Both carry fixed messages of ours, never provider or credential detail.
        print("PRIVATE_R2_UPDATE_BLOCKED: " + str(exc) + "; inspect canonical before retry or rollback",
              file=sys.stderr)
        return 1
    except Exception as exc:
        print("PRIVATE_R2_UPDATE_BLOCKED: " + type(exc).__name__
              + "; inspect canonical before retry or rollback", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
