"""Owner-dispatched, read-only registered staging backend prerequisites.

No OCI/Vault/Cloudflare/Mongo write or authentication attempt. Inspect source
image/attestation and report only the names/states of relevant environment
configuration. Never print URI, user, host, key, credential or provider output.
"""
import datetime as dt
import json
import os
import re
import subprocess
import sys
from urllib.parse import parse_qs, urlsplit

import project_onboarding as onboarding
import staging_dispatch as dispatch

PROJECT = "tactics-of-matthias"
ACTION = "backend-plan"
CONFIRM = "OBSERVE_REGISTERED_STAGING_BACKEND"
IMAGE = "ghcr.io/evilsysadmin/tactics-api"
DATABASE = "shadowops_tactics_staging"
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
REQUIRED = ("TACTICS_STAGING_MONGO_URI", "OCI_TENANCY_OCID", "OCI_USER_OCID",
            "OCI_FINGERPRINT", "OCI_PRIVATE_KEY", "CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN",
            "SHADOWOPS_STAGING_ONBOARDING_TOKEN")


def admitted(env, *, now=None, call=dispatch.gh):
    dispatch.check_context(env, "workflow_dispatch")
    request, issue, infra, source = (env.get(key, "") for key in
        ("REQUEST_ID", "DISPATCH_ISSUE", "INFRA_SHA", "SOURCE_SHA"))
    dispatch.require(dispatch.NUMBER.fullmatch(request) and dispatch.NUMBER.fullmatch(issue))
    dispatch.require(infra == env["GITHUB_SHA"] and dispatch.SHA.fullmatch(source))
    dispatch.require(env.get("PROJECT") == PROJECT and env.get("CONFIRM") == CONFIRM)
    dispatch.require(env.get("GITHUB_ACTOR") == "github-actions[bot]" and
                     env.get("GITHUB_TRIGGERING_ACTOR") == "github-actions[bot]")
    prefix = f"repos/{dispatch.REPO}"
    current = call(f"{prefix}/issues/{issue}")
    comment = call(f"{prefix}/issues/comments/{request}")
    dispatch.require(current["state"] == "open" and "pull_request" not in current
                     and str(current["number"]) == issue and dispatch.owner(current["user"])
                     and current["author_association"] == "OWNER")
    dispatch.require(comment["id"] == int(request) and dispatch.owner(comment["user"])
                     and comment["author_association"] == "OWNER"
                     and comment["issue_url"] == f"https://api.github.com/{prefix}/issues/{issue}"
                     and comment["created_at"] == comment["updated_at"]
                     and comment["body"] == f"/shadowops staging {ACTION} {PROJECT} {infra} {source}")
    created = dt.datetime.fromisoformat(comment["created_at"].replace("Z", "+00:00"))
    dispatch.require(dt.timedelta(0) <= (now or dt.datetime.now(dt.timezone.utc)) - created <= dt.timedelta(hours=2))
    dispatch.require(call(f"{prefix}/git/ref/heads/main")["object"]["sha"] == infra)
    return request, infra, source


def valid_mongo_uri(value):
    """Match the staged Go runtime's database and TLS boundary, without connecting."""
    try:
        if not isinstance(value, str) or not value or len(value) > 4096:
            return False
        url = urlsplit(value)
        if (url.scheme != "mongodb+srv" or not url.username or not url.password
                or url.port is not None or not url.hostname or not url.hostname.endswith(".mongodb.net")
                or url.path != "/" + DATABASE or url.fragment):
            return False
        query = parse_qs(url.query, keep_blank_values=True, strict_parsing=True)
        allowed = {"tls", "authSource", "retryWrites", "w", "appName"}
        if not query.keys() <= allowed or any(len(v) != 1 or not v[0] for v in query.values()):
            return False
        return (query.get("tls") == ["true"] and query.get("authSource") in (["admin"], [DATABASE])
                and query.get("retryWrites", ["true"])[0] in ("true", "false")
                and query.get("w", ["majority"])[0] == "majority"
                and len(query.get("appName", [""])[0]) <= 128)
    except (ValueError, TypeError):
        return False


def image_observation(source, *, call=dispatch.gh, runner=subprocess.run):
    """Same read-only manifest/provenance checks as the existing Chronicles admission."""
    if not dispatch.SHA.fullmatch(source):
        raise ValueError("invalid source")
    repo = "evilsysadmin/" + PROJECT
    try:
        if call(f"repos/{repo}/git/ref/heads/main")["object"]["sha"] != source:
            return {"status": "source-superseded"}
        def manifest(ref):
            data = runner(["docker", "buildx", "imagetools", "inspect", ref,
                           "--format", "{{json .Manifest}}"], capture_output=True,
                          check=True, timeout=40).stdout
            if len(data) > 131072:
                raise ValueError("manifest too large")
            return json.loads(data)
        value = manifest(IMAGE + ":staging-" + source)
        digest = value.get("digest", "")
        if not DIGEST.fullmatch(digest):
            return {"status": "image-digest-unverified"}
        pinned = manifest(IMAGE + "@" + digest)
        if pinned.get("digest") != digest:
            return {"status": "image-digest-unverified"}
        platforms = {(x.get("platform", {}).get("os"), x.get("platform", {}).get("architecture"))
                     for x in pinned.get("manifests", [])}
        if not {("linux", "arm64"), ("linux", "amd64")} <= platforms:
            return {"status": "image-platform-unverified"}
        runner(["gh", "attestation", "verify", "oci://" + IMAGE + "@" + digest,
                "--owner", "evilsysadmin", "--signer-workflow", repo + "/.github/workflows/api.yml",
                "--source-ref", "refs/heads/main", "--source-digest", source],
               capture_output=True, check=True, timeout=60)
        if call(f"repos/{repo}/git/ref/heads/main")["object"]["sha"] != source:
            return {"status": "source-superseded"}
        return {"status": "image-attested", "digest": digest}
    except Exception:
        return {"status": "registry-or-attestation-unverified"}


def observe(env, *, admit=admitted, image=image_observation, root=onboarding.ROOT):
    request, infra, source = admit(env)
    descriptor = onboarding.catalog(root)[PROJECT]
    if (descriptor["backend"].get("provider") != "oci-a1"
            or descriptor["backend"].get("rollout") != "deferred"
            or descriptor["persistence"].get("database") != DATABASE
            or descriptor["environment"] != "staging"
            or descriptor["identity"]["audience"] != "tactics"):
        raise ValueError("unreviewed backend descriptor")
    missing = [key for key in REQUIRED if (not env.get(key) if key == "TACTICS_STAGING_MONGO_URI"
                else env.get(key + "_PRESENT") != "true")]
    uri = env.get("TACTICS_STAGING_MONGO_URI", "")
    mongo = "missing" if not uri else ("syntax-valid" if valid_mongo_uri(uri) else "invalid")
    candidate = image(source)
    if admit(env) != (request, infra, source):
        raise ValueError("stale observation")
    return {"request_id": request, "infra_sha": infra, "source_sha": source, "project": PROJECT,
            "environment": "staging", "image": candidate,
            "missing_configuration_names": missing, "mongo_uri": mongo,
            "mongo_privileges_verified": False, "oci_wrapper_verified": False,
            "tunnel_ownership_verified": False, "identity_custody_verified": False,
            "provisioning_authorized": False, "writes": 0}


def main():
    try:
        result = observe(os.environ)
        print("REGISTERED_BACKEND_PLAN " + json.dumps(result, sort_keys=True))
        # A plan may succeed with blockers: its explicit flags never authorize writes.
        return 0
    except Exception:
        print("REGISTERED_BACKEND_PLAN_BLOCKED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
