"""First registered staging publication, behind a verified deny-all shell.

Only the protected main workflow may call this entrypoint. No activation,
new Vault material, production release, recovery retry or rollback here.
"""
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import urllib.request

import project_onboarding as onboarding
import project_registered_holding as holding
import project_registered_holding_evidence as evidence
import project_registered_web_package as package
import project_registered_pages_provision as provision
import project_pages_inventory as pages
import project_pages_publish as publisher
import project_release_admission as admission
import project_staging_protection as protection
from project_registered_identity import ConsumerPolicy
from tactical_staging_publish import issuer_keys_ready
import tactical_infra_revision as infra


class PublishBlocked(ValueError):
    pass


PROOF = re.compile(r"soc1_[A-Za-z0-9_-]{43}\Z")


def require_context(env):
    expected = {"GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REPOSITORY": evidence.REPO, "GITHUB_REF": "refs/heads/main",
                "GITHUB_RUN_ATTEMPT": "1", "REGISTERED_PAGES_APPLY_ENABLED": "enabled",
                "REGISTERED_PUBLISH_CONFIRM": "PUBLISH_REGISTERED_STAGING_FIRST"}
    if any(env.get(k) != v for k, v in expected.items()):
        raise PublishBlocked("Explicit first-publication context required")
    sha = env.get("REVIEWED_INFRA_SHA", "")
    if not admission.SHA.fullmatch(sha) or env.get("GITHUB_SHA") != sha:
        raise PublishBlocked("Reviewed Infra revision required")
    for key in ("SOURCE_SHA", "HOLDING_SHA"):
        if not admission.SHA.fullmatch(env.get(key, "")):
            raise PublishBlocked("Exact source and holding revisions required")
    if not re.fullmatch(r"[a-f0-9]{32}", env.get("HOLDING_REQUEST_ID", "")):
        raise PublishBlocked("Exact holding request required")
    tokens = [env.get(k, "") for k in ("CLOUDFLARE_INVENTORY_READ_TOKEN",
                                      "PAGES_DEPLOY_TOKEN", "PAGES_PROVISION_TOKEN")]
    if not all(tokens) or len(set(tokens)) != 3:
        raise PublishBlocked("Separate inventory, provision and deploy credentials required")


def identity_ready(policy, *, read=protection.read_public, keys=issuer_keys_ready):
    status, body = read(protection.ISSUER + "/login?app=" + policy.audience, body=True)
    if status != 200 or not isinstance(body, bytes) or (
            policy.origin + "/?shadowops=central").encode() not in body:
        raise PublishBlocked("Registered Identity callback not active")
    keys()


def bind_once(client, policy, proof, *, token, target, opener=None):
    if not isinstance(proof, str) or not PROOF.fullmatch(proof):
        raise PublishBlocked("Independent existing consumer proof required")
    name = policy.plan()["credential_binding"]
    path = "/accounts/" + client.account + "/pages/projects/" + target
    body = {"deployment_configs": {"production": {
        "env_vars": {name: {"type": "secret_text", "value": proof}}}}}
    request = urllib.request.Request(pages.API + path, method="PATCH",
        data=json.dumps(body).encode(), headers={"Authorization": "Bearer " + token,
            "Content-Type": "application/json", "Accept": "application/json"})
    try:
        transport = opener or urllib.request.build_opener(protection.NoRedirect())
        with transport.open(request, timeout=20) as response:
            raw = response.read(2_000_001)
            if response.status != 200 or len(raw) > 2_000_000:
                raise PublishBlocked("Binding outcome unverified")
        value = json.loads(raw)
        if not isinstance(value, dict) or value.get("success") is not True:
            raise PublishBlocked("Binding outcome unverified")
        result = value.get("result")
        if not isinstance(result, dict) or result.get("name") != target:
            raise PublishBlocked("Binding target unverified")
    except (OSError, ValueError, UnicodeError):
        raise PublishBlocked("Binding outcome unknown; inspect before retry") from None


def first_publish(project, sha, holding_sha, request_id, bundle, *, client, actions,
                  proof_reader, fence, env, root=onboarding.ROOT, ready=identity_ready,
                  bind=bind_once, upload=publisher._run_plan,
                  audit_holding=holding.postflight, observe=protection.observe,
                  sleep=time.sleep):
    require_context(env)
    if (project, sha, holding_sha, request_id) != (
            env.get("PROJECT"), env["SOURCE_SHA"], env["HOLDING_SHA"], env["HOLDING_REQUEST_ID"]):
        raise PublishBlocked("Publication inputs differ from reviewed dispatch")
    policy = ConsumerPolicy(project, root=root)
    target, host = provision._target(project, root)
    if client.account != env.get("CLOUDFLARE_ACCOUNT_ID"):
        raise PublishBlocked("Cloudflare account mismatch")
    evidence.verify(actions, project, holding_sha, request_id)
    fence()
    ready(policy)
    audit_holding(project, holding_sha, client, root=root, allow_routing=True, require_owned=True)
    receipt = package.prepare_admitted(project, sha, bundle, root=root,
        private_token=env.get("PRIVATE_SOURCE_TOKEN", ""), public_token=env.get("PUBLIC_SOURCE_TOKEN", ""))
    digest = receipt["source_artifact_digest"]
    plan = publisher.plan_registered_upload(project, bundle, sha, digest, root=root)
    proof = proof_reader(policy.audience)
    if not isinstance(proof, str) or not PROOF.fullmatch(proof):
        raise PublishBlocked("Independent existing consumer proof required")
    ready(policy)
    audit_holding(project, holding_sha, client, root=root, allow_routing=True, require_owned=True)
    fence()
    # Creation-only: an existing binding (even after an uncertain PATCH) blocks
    # the unbound holding audit above. Never silently retry a mutation.
    bind(client, policy, proof, token=env["PAGES_PROVISION_TOKEN"], target=target)
    audit_holding(project, holding_sha, client, root=root, allow_routing=True,
                  require_owned=True, bound=True)
    if proof_reader(policy.audience) != proof:
        raise PublishBlocked("Consumer custody changed before upload")
    ready(policy)
    fence()
    if publisher.plan_registered_upload(project, bundle, sha, digest, root=root) != plan:
        raise PublishBlocked("Prepared package changed before upload")
    upload(plan, {**env, "CLOUDFLARE_API_TOKEN": env["PAGES_DEPLOY_TOKEN"]})
    # Read-only convergence after exactly one upload.
    for attempt in range(6):
        _, snapshot = holding.inventory(project, client, root=root, empty=False, allow_routing=True, bound=True)
        inventory, _ = pages._inspect(client, project_name=target, hostname=host)
        if tuple(inventory[k] for k in ("project", "domain", "dns")) != provision.OWNED:
            raise PublishBlocked("Published domain ownership differs")
        canonical = snapshot.get("canonical_deployment")
        if pages.canonical_source_sha(canonical) == sha:
            metadata = canonical["deployment_trigger"]["metadata"]
            if metadata.get("commit_message") != plan["argv"][-1]:
                raise PublishBlocked("Published composite receipt differs")
            result = observe(snapshot, project_name=target, hostname=host, audience=policy.audience)
            if result.get("status") == "observed":
                return {"project": project, "source_sha": sha, "source_artifact_digest": digest,
                        "deployment": "canonical-and-guest-denial-observed",
                        "authenticated_gameplay": "not-verified"}
        if attempt != 5:
            sleep(10)
    raise PublishBlocked("Publication outcome unverified; inspect before retry")


def main():
    env = os.environ
    try:
        require_context(env)
        project = env["PROJECT"]
        ConsumerPolicy(project)
        policy, private = onboarding.release_registration(project)
        source = admission.GithubEvidenceReader(policy,
            env.get("PRIVATE_SOURCE_TOKEN" if private else "PUBLIC_SOURCE_TOKEN", ""), private=private)
        def fence():
            if infra.head(infra.read_api) != env["REVIEWED_INFRA_SHA"]:
                raise PublishBlocked("Infra main advanced")
            if admission.current_sha(source, policy) != env["SOURCE_SHA"]:
                raise PublishBlocked("Source main advanced")
        import oci
        from identity_staging_provision import read_consumer_proof
        client = pages.CloudflareClient({"CLOUDFLARE_ACCOUNT_ID": env["CLOUDFLARE_ACCOUNT_ID"],
                                         "CLOUDFLARE_API_TOKEN": env["CLOUDFLARE_INVENTORY_READ_TOKEN"]})
        with tempfile.TemporaryDirectory(prefix="registered-first-", dir=env["RUNNER_TEMP"]) as directory:
            result = first_publish(project, env["SOURCE_SHA"], env["HOLDING_SHA"],
                env["HOLDING_REQUEST_ID"], Path(directory) / "bundle", client=client,
                actions=evidence.Reader(env.get("GH_TOKEN", "")),
                proof_reader=lambda audience: read_consumer_proof(oci, env, audience),
                fence=fence, env=env)
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception:
        print("REGISTERED_FIRST_PUBLICATION_BLOCKED; inspect before retry", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
