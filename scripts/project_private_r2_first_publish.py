"""First private R2 staging Worker activation behind an exact deny-only shell.

No R2 writes, Identity activation, production, blind retries or proof output.
A canonical receipt + guest denial is not authenticated gameplay evidence.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import urllib.request

import project_onboarding as onboarding
import project_pages_inventory as pages
import project_pages_publish as publisher
import project_private_r2 as private_r2
import project_private_r2_package as package
import project_private_r2_publish as objects
import project_private_r2_worker as worker
import project_registered_first_publish as registered_first
import project_registered_holding as holding
import project_registered_holding_evidence as evidence
import project_registered_identity as identity
import project_release_admission as admission
import project_registered_pages_provision as provision
import project_staging_protection as protection
import tactical_infra_revision as infra
import project_tactics_private_r2_admission as tactics


class PublicationBlocked(ValueError):
    pass


CONFIRM = "PUBLISH_PRIVATE_R2_STAGING_FIRST"
RELEASE_PATH = re.compile(r"releases/[a-f0-9]{16}\Z")


def require_context(env):
    expected = {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REPOSITORY": evidence.REPO,
                "GITHUB_REF": "refs/heads/main", "GITHUB_ACTOR": "github-actions[bot]" if env.get("PROJECT")==tactics.PROJECT else "evilsysadmin",
                "GITHUB_RUN_ATTEMPT": "1", "PRIVATE_R2_FIRST_CONFIRM": CONFIRM,
                "REGISTERED_PAGES_APPLY_ENABLED": "enabled"}
    if any(env.get(k) != v for k, v in expected.items()):
        raise PublicationBlocked("Explicit private first publication context required")
    sha = env.get("GITHUB_SHA", "")
    if not admission.SHA.fullmatch(sha) or env.get("REVIEWED_INFRA_SHA") != sha:
        raise PublicationBlocked("Exact Infra revision required")
    if (not admission.SHA.fullmatch(env.get("SOURCE_SHA", ""))
            or not admission.SHA.fullmatch(env.get("HOLDING_SHA", ""))
            or not re.fullmatch(r"[a-f0-9]{32}", env.get("HOLDING_REQUEST_ID", ""))
            or not RELEASE_PATH.fullmatch(env.get("CONFIRM_RELEASE", ""))):
        raise PublicationBlocked("Exact source, holding and release required")
    creds = [env.get(k, "") for k in ("CLOUDFLARE_INVENTORY_READ_TOKEN",
                                      "PAGES_DEPLOY_TOKEN", "PAGES_PROVISION_TOKEN")]
    if not all(creds) or len(set(creds)) != 3:
        raise PublicationBlocked("Separate existing inventory, provision and deploy credentials required")
    if env.get("PROJECT")==tactics.PROJECT:
        tactics.admit(env)



def plan_worker(project, candidate, edge, sha, *, root=onboarding.ROOT):
    target, _ = provision._locked_target(project, root)
    value = package.validate(project, candidate, sha, root=root)
    release, expected = worker.render(project, candidate, root=root)
    edge = Path(edge)
    if edge.is_symlink() or not edge.is_dir() or {p.name for p in edge.iterdir()} != {worker.WORKER, "_routes.json"}:
        raise PublicationBlocked("Exact Worker-only deployment directory required")
    routes = (json.dumps(worker.ROUTES, sort_keys=True) + "\n").encode()
    for name, body in ((worker.WORKER, expected), ("_routes.json", routes)):
        path = edge / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size != len(body) or path.read_bytes() != body:
            raise PublicationBlocked("Compiled Worker package differs")
    stamp = {"schema": 1, "project": project, "environment": "staging",
             "source": sha, "artifact": value["sourceArtifact"]["digest"], "release": release,
             "worker": hashlib.sha256(expected).hexdigest(), "routes": hashlib.sha256(routes).hexdigest()}
    tag = "shadowops-private-r2-v1:" + hashlib.sha256(
        json.dumps(stamp, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {"argv": ["npx", "--yes", "wrangler@" + publisher.WRANGLER_VERSION, "pages", "deploy",
                     str(edge.absolute()), "--project-name", target, "--branch", "main",
                     "--commit-hash", sha, "--commit-dirty=false", "--commit-message", tag],
            "tag": tag, "release": release, "source_sha": sha, "publication_authorized": False}


def bind_once(client, policy, proof, *, project, token, root=onboarding.ROOT, opener=None):
    if not isinstance(proof, str) or not registered_first.PROOF.fullmatch(proof):
        raise PublicationBlocked("Existing consumer proof required")
    target, _ = provision._locked_target(project, root)
    bucket = private_r2.target(project, root=root)["bucket"]
    key = policy.plan()["credential_binding"]
    body = {"deployment_configs": {"production": {
        "env_vars": {key: {"type": "secret_text", "value": proof}},
        "r2_buckets": {worker.BINDING: {"name": bucket}}}}}
    if not private_r2.ACCOUNT.fullmatch(client.account) or not isinstance(token, str) or not token:
        raise PublicationBlocked("Exact provisioning account required")
    path = "/accounts/" + client.account + "/pages/projects/" + target
    request = urllib.request.Request(pages.API + path, method="PATCH", data=json.dumps(body).encode(),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json", "Accept": "application/json"})
    try:
        transport = opener or urllib.request.build_opener(protection.NoRedirect())
        with transport.open(request, timeout=20) as response:
            raw = response.read(2_000_001)
            if response.status != 200 or len(raw) > 2_000_000:
                raise PublicationBlocked("Binding outcome unverified")
        value = json.loads(raw)
        if (not isinstance(value, dict) or value.get("success") is not True
                or not isinstance(value.get("result"), dict) or value["result"].get("name") != target):
            raise PublicationBlocked("Binding target unverified")
    except (OSError, ValueError, UnicodeError):
        raise PublicationBlocked("Binding outcome unknown; inspect before retry") from None


def verify_objects(s3, bucket, manifest, entries):
    if manifest["bucket"] != bucket.bucket:
        raise PublicationBlocked("Candidate belongs to another bucket")
    objects.require_private(bucket)
    existing = objects.inventory(s3, bucket.bucket, manifest["profile"])
    projected = objects.projection(existing, entries)
    if projected["newBytes"] != 0:
        raise PublicationBlocked("Private release incomplete")
    for key, (_, metadata) in entries.items():
        objects.verify_remote(s3, bucket.bucket, key, metadata)
    objects.require_private(bucket)


def guest_verified(snapshot, target, hostname, filenames, prior_aliases, *, read=protection.read_public):
    aliases = set(protection.alias_hosts(snapshot, target)) | set(prior_aliases)
    paths = ["/", "/release.json", "/_worker.js"] + ["/" + name for name in sorted(filenames)]
    for host in sorted(aliases):
        for path in paths:
            if read("https://" + host + path, body=False)[0] != 404:
                return False
    for path in paths:
        if read("https://" + hostname + path, body=False)[0] != 401:
            return False
    return True


def first_publish(project, sha, holding_sha, request_id, candidate, edge, *, client, bucket, s3, actions,
                  proof_reader, fence, env, root=onboarding.ROOT,
                  ready=registered_first.identity_ready, bind=bind_once, upload=publisher._run_plan,
                  audit_holding=holding.postflight, observe=guest_verified, sleep=time.sleep,
                  prepare=objects.admitted_candidate):
    require_context(env)
    if project not in ("shadowops-black-protocol", tactics.PROJECT):
        raise PublicationBlocked("No reviewed first-publication credential mapping")
    if (project, sha, holding_sha, request_id) != (env.get("PROJECT"), env["SOURCE_SHA"],
                                                   env["HOLDING_SHA"], env["HOLDING_REQUEST_ID"]):
        raise PublicationBlocked("Inputs differ from reviewed dispatch")
    spec = private_r2.target(project, root=root)
    if (client.account != bucket.account or client.account != env.get("CLOUDFLARE_ACCOUNT_ID")
            or bucket.bucket != spec["bucket"]):
        raise PublicationBlocked("Private bucket account or target differs")
    policy = identity.ConsumerPolicy(project, root=root)
    target, hostname = provision._locked_target(project, root)
    print("PRIVATE_R2_FIRST_PHASE verify-holding-evidence", flush=True)
    evidence.verify(actions, project, holding_sha, request_id)
    fence()
    ready(policy)
    audit_holding(project, holding_sha, client, root=root, allow_routing=True, require_owned=True)
    _, old = holding.inventory(project, client, root=root, empty=False, allow_routing=True)
    prior_aliases = protection.alias_hosts(old, target)
    prior_identity = pages.canonical_identity(old["canonical_deployment"])
    print("PRIVATE_R2_FIRST_PHASE admit-and-verify-r2", flush=True)
    manifest, receipt = prepare(project, sha, candidate, token=env.get("SOURCE_READ_TOKEN", ""), root=root)
    manifest, entries = objects.entries_for(project, candidate, sha, root=root)
    objects.require_receipt(manifest, receipt)
    if env["CONFIRM_RELEASE"] != "releases/" + manifest["release"]:
        raise PublicationBlocked("Confirmed release differs")
    verify_objects(s3, bucket, manifest, entries)
    worker.package_worker(project, candidate, edge, root=root)
    plan = plan_worker(project, candidate, edge, sha, root=root)
    proof = proof_reader(policy.audience)
    if not isinstance(proof, str) or not registered_first.PROOF.fullmatch(proof):
        raise PublicationBlocked("Existing consumer proof required")
    ready(policy)
    audit_holding(project, holding_sha, client, root=root, allow_routing=True, require_owned=True)
    _, current = holding.inventory(project, client, root=root, empty=False, allow_routing=True)
    pages.require_same_canonical_identity(prior_identity, pages.canonical_identity(current["canonical_deployment"]))
    fence()
    objects.require_private(bucket)
    # Exact first bind; no mutation if a previous attempt left any binding.
    print("PRIVATE_R2_FIRST_PHASE bind-once", flush=True)
    bind(client, policy, proof, project=project, token=env["PAGES_PROVISION_TOKEN"], root=root)
    audit_holding(project, holding_sha, client, root=root, allow_routing=True,
                  require_owned=True, bound=True, private_r2_bound=True)
    if proof_reader(policy.audience) != proof:
        raise PublicationBlocked("Consumer custody changed")
    ready(policy)
    verify_objects(s3, bucket, manifest, entries)
    _, current = holding.inventory(project, client, root=root, empty=False, allow_routing=True,
                                   bound=True, private_r2_bound=True)
    pages.require_same_canonical_identity(prior_identity, pages.canonical_identity(current["canonical_deployment"]))
    fence()
    if plan_worker(project, candidate, edge, sha, root=root) != plan:
        raise PublicationBlocked("Worker package changed before upload")
    print("PRIVATE_R2_FIRST_PHASE upload-once", flush=True)
    upload(plan, {**env, "CLOUDFLARE_API_TOKEN": env["PAGES_DEPLOY_TOKEN"]})
    # Read-only convergence after exactly one upload.
    print("PRIVATE_R2_FIRST_PHASE observe-canonical-and-guest-denial", flush=True)
    for attempt in range(10):
        state, snapshot = pages._inspect(client, project_name=target, hostname=hostname)
        if registered_state(state) != provision.OWNED:
            raise PublicationBlocked("Published domain ownership differs")
        _, checked = holding.inventory(project, client, root=root, empty=False, allow_routing=True,
                                       bound=True, private_r2_bound=True)
        if snapshot.get("canonical_deployment") != checked.get("canonical_deployment"):
            raise PublicationBlocked("Canonical deployment changed during observation")
        try:
            actual = pages.canonical_identity(snapshot.get("canonical_deployment"))
        except pages.InventoryError:
            actual = None
        if actual and actual[0] == sha:
            metadata = snapshot["canonical_deployment"]["deployment_trigger"]["metadata"]
            if metadata.get("commit_message") != plan["tag"]:
                raise PublicationBlocked("Published private composite receipt differs")
            if observe(snapshot, target, hostname, manifest["files"], prior_aliases):
                if project==tactics.PROJECT and not tactics.guest_frontend_api():
                    raise PublicationBlocked("Protected API relay guest denial unverified")
                objects.require_private(bucket)
                ready(policy)
                return {"project": project, "source_sha": sha, "release": manifest["release"],
                        "deployment": "canonical-and-guest-denial-observed",
                        "authenticated_gameplay": "not-verified"}
        elif actual and actual != prior_identity:
            raise PublicationBlocked("Unexpected canonical deployment after upload")
        if attempt != 9:
            sleep(10)
    raise PublicationBlocked("Publication outcome unverified; inspect before retry")


def registered_state(state):
    return tuple(state[k] for k in ("project", "domain", "dns"))


def main():
    env = os.environ
    try:
        require_context(env)
        project = env["PROJECT"]
        spec = private_r2.target(project)
        policy, private = onboarding.release_registration(project)
        source = admission.GithubEvidenceReader(policy, env.get("SOURCE_READ_TOKEN", ""), private=private)
        expected = admission.admit(source, env["SOURCE_SHA"], policy, allow_ancestor=True)
        def fence():
            if project==tactics.PROJECT:
                tactics.admit(env)
            if infra.head(infra.read_api) != env["REVIEWED_INFRA_SHA"]:
                raise PublicationBlocked("Infra main advanced")
            if admission.admit(source, env["SOURCE_SHA"], policy, allow_ancestor=True) != expected:
                raise PublicationBlocked("Source evidence changed")
        import oci
        from identity_staging_provision import read_consumer_proof
        client = pages.CloudflareClient({"CLOUDFLARE_ACCOUNT_ID": env["CLOUDFLARE_ACCOUNT_ID"],
                                         "CLOUDFLARE_API_TOKEN": env["CLOUDFLARE_INVENTORY_READ_TOKEN"]})
        bucket = private_r2.Client(env, spec["bucket"])
        with tempfile.TemporaryDirectory(prefix="private-r2-first-", dir=env["RUNNER_TEMP"]) as directory:
            result = first_publish(project, env["SOURCE_SHA"], env["HOLDING_SHA"], env["HOLDING_REQUEST_ID"],
                Path(directory)/"candidate", Path(directory)/"edge", client=client, bucket=bucket,
                s3=objects.s3_client(env), actions=evidence.Reader(env.get("GH_TOKEN", "")),
                proof_reader=lambda audience: read_consumer_proof(oci, env, audience),
                fence=fence, env=env)
        print("PRIVATE_R2_FIRST_PUBLISHED " + json.dumps(result, sort_keys=True))
        return 0
    except Exception:
        print("PRIVATE_R2_FIRST_PUBLICATION_BLOCKED; inspect before retry", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
