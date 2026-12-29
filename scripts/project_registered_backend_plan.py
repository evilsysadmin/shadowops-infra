"""Owner-dispatched, read-only registered staging backend prerequisites.

No OCI/Vault/Cloudflare/Mongo write or authentication attempt. Inspect source
image/attestation and report only fixed custody metadata and named missing configuration. Never print URI, user, host, key, credential or provider output.
"""
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys

import project_onboarding as onboarding
import project_registered_backend as backend
import staging_dispatch as dispatch
import a1_backend_source_lineage as lineage

PROJECT = backend.controlled_project(os.environ)
AUDIENCE = {"tactics-of-matthias": "tactics", "tactical-shadowops": "tactical"}[PROJECT]
ACTION = "backend-plan"
CONFIRM = "OBSERVE_REGISTERED_STAGING_BACKEND"
IMAGE = "ghcr.io/evilsysadmin/" + AUDIENCE + "-api"
DATABASE = "shadowops_" + AUDIENCE + "_staging"
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
PRIVATE_REQUIRED = ("IDENTITY_ATLAS_PROJECT_ID", "ATLAS_API_PUBLIC_KEY", "ATLAS_API_PRIVATE_KEY",
                    "IDENTITY_ATLAS_STAGING_RUNTIME_URI", "IDENTITY_ATLAS_STAGING_INVENTORY_URI",
                    "IDENTITY_ATLAS_STAGING_BACKUP_URI", "OCI_TENANCY_OCID", "OCI_USER_OCID",
                    "OCI_FINGERPRINT", "OCI_PRIVATE_KEY")
PRESENCE_REQUIRED = ("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN",
                     "SHADOWOPS_STAGING_ONBOARDING_TOKEN")
REQUIRED = PRIVATE_REQUIRED + PRESENCE_REQUIRED


class PlanBlocked(ValueError):
    """Fixed, non-sensitive diagnostic classifications only."""


def phase(name, operation):
    try:
        return operation()
    except PlanBlocked:
        raise
    except Exception:
        raise PlanBlocked(name) from None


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
    repo=call("repos/evilsysadmin/"+PROJECT)
    dispatch.require(repo.get("id")==backend.target(PROJECT)["source_repository_id"]
                     and repo.get("full_name")=="evilsysadmin/"+PROJECT
                     and repo.get("default_branch")=="main" and repo.get("private") is False)
    head=call("repos/evilsysadmin/"+PROJECT+"/git/ref/heads/main")["object"]["sha"]
    dispatch.require(lineage.classify(PROJECT,source,head,call) in ("exact-main","backend-compatible-ancestor"))
    return request, infra, source


def valid_mongo_uri(value):
    return backend.valid_mongo_uri(value, DATABASE)


def image_observation(source, *, call=dispatch.gh, runner=subprocess.run):
    """Same read-only manifest/provenance checks as the existing Chronicles admission."""
    if not dispatch.SHA.fullmatch(source):
        raise ValueError("invalid source")
    repo = "evilsysadmin/" + PROJECT
    try:
        def compatible():
            head=call(f"repos/{repo}/git/ref/heads/main")["object"]["sha"]
            return lineage.classify(PROJECT,source,head,call)
        relation=compatible()
        if relation not in ("exact-main","backend-compatible-ancestor"):
            return {"status": relation}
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
        relation=compatible()
        if relation not in ("exact-main","backend-compatible-ancestor"):
            return {"status": relation}
        return {"status": "image-attested", "digest": digest, "source_lineage": relation}
    except Exception:
        return {"status": "registry-or-attestation-unverified"}


def identity_read(operation, sdk):
    """Finite classifications only; never surface provider or bundle content."""
    from identity_staging_bundle import BundleError
    from project_registered_identity import RegisteredIdentityBlocked
    from radar_identity_vault import CustodyBlocked
    from project_registered_custody_operator import VAULT_REASONS
    try:
        return operation()
    except RegisteredIdentityBlocked:
        raise PlanBlocked("identity-registration") from None
    except CustodyBlocked as exc:
        raise PlanBlocked("identity-" + VAULT_REASONS.get(str(exc), "vault-unclassified")) from None
    except BundleError:
        raise PlanBlocked("identity-bundle-validation") from None
    except Exception as exc:
        service_error = getattr(getattr(sdk, "exceptions", None), "ServiceError", None)
        status = getattr(exc, "status", None)
        if isinstance(service_error, type) and isinstance(exc, service_error):
            if type(status) is int and status in (401, 403, 404, 429):
                raise PlanBlocked("identity-vault-http-" + str(status)) from None
            if type(status) is int and 500 <= status <= 599:
                raise PlanBlocked("identity-vault-http-5xx") from None
        raise PlanBlocked("identity-custody-read") from None


def custody_observation(env, request, fence, *, sdk=None, root=onboarding.ROOT,
                        factory=None, store_factory=None, identity_observe=None):
    """Observe the actual create-only Mongo candidate and Identity custody.

    The controller returns no URI, key, credential, provider ID, or raw response.
    """
    from project_registered_backend_mongo import GameMongoVault, read_verified_candidate, URI_KEYS
    from identity_staging_atlas_role_manager import Client
    from oci_control_plane import config_from_env
    from project_registered_custody import observe as registered_observe
    if sdk is None:
        import oci as sdk
    factory=factory or Client
    store_factory=store_factory or GameMongoVault
    identity_observe=identity_observe or registered_observe
    fence()
    config=phase("oci-config",lambda:config_from_env(sdk,env))
    store=phase("vault-binding",lambda:store_factory(sdk,config,request))
    client=phase("atlas-client",lambda:factory(env["ATLAS_API_PUBLIC_KEY"],env["ATLAS_API_PRIVATE_KEY"]))
    from project_registered_backend_mongo import PhaseBlocked
    try:
        bundle=read_verified_candidate(client,env["IDENTITY_ATLAS_PROJECT_ID"],
            [env[key] for key in URI_KEYS],store,fence=fence,root=root)
    except PhaseBlocked as exc:
        # Only the finite classifications from our offline candidate reader.
        allowed={"mongo-atlas-binding","mongo-vault-read","mongo-bundle-admission",
                 "mongo-user-metadata","mongo-atlas-recheck","mongo-vault-recheck"}
        name=str(exc)
        raise PlanBlocked(name if name in allowed else "mongo-custody") from None
    except Exception:
        raise PlanBlocked("mongo-custody") from None
    fence()
    if backend.PROFILES[PROJECT]==backend.SAVE_PROFILE:
        return {"mongo_custody":"absent" if bundle is None else "metadata-exact","identity_custody":"not-used"}
    identity=identity_read(lambda:identity_observe(sdk,config,store.vault,store.compartment,PROJECT,root=root), sdk)
    if (identity.get("project")!=PROJECT or identity.get("status") not in ("absent","present")
            or type(identity.get("version")) is not int or identity["version"]<1
            or identity.get("changed") is not False or identity.get("activation")!="not-verified"):
        raise PlanBlocked("identity-custody-receipt")
    fence()
    return {"mongo_custody":"absent" if bundle is None else "metadata-exact",
            "identity_custody":identity["status"]}


def host_reason(value):
    from project_registered_backend_prepare import HOST_BLOCK_REASONS
    allowed={"host-"+r for r in HOST_BLOCK_REASONS}|{"host-command-timed-out","host-command-not-executed",
        "host-failed-output-unverified","host-success-receipt-unverified","host-admission-unverified",
        "host-inspect-timeout","host-binding-changed","oci-inspect-submit-unverified",
        "host-region-unverified","host-wrapper-source-unverified","source-not-exact-main"}
    return value if isinstance(value,str) and value in allowed else "host-admission-unverified"


def host_observation(env, request, infra, source, digest, fence, *, root=onboarding.ROOT,
                     sdk=None, call=dispatch.gh, inspect=None, find=None, runtime_inspect=None):
    """Reuse the existing fixed installed first-backend inspector, read-only.

    The root wrapper independently requires exact current game and Infra main,
    signed image, installed policy and capacity. Compatible ancestors remain
    valid metadata evidence but cannot cross that stricter host boundary.
    No prepare, Vault creation, tunnel, image pull, service start or DNS.
    """
    from oci_control_plane import config_from_env, verified_run_command_host, DEFAULT_REGION
    from project_registered_backend_prepare import host_inspect, Blocked as HostBlocked, ExistingBackend, PROJECT as prepare_project
    if sdk is None:
        import oci as sdk
    inspect=inspect or host_inspect
    find=find or verified_run_command_host
    from project_registered_backend_runtime_probe import inspect as probe_runtime
    runtime_inspect=runtime_inspect or probe_runtime
    if prepare_project!=PROJECT:
        raise PlanBlocked("host-project-mismatch")
    def exact_source():
        return call(f"repos/evilsysadmin/{PROJECT}/git/ref/heads/main")["object"]["sha"]==source
    fence()
    if not exact_source():
        return {"status":"blocked","reason":"source-not-exact-main"}
    try:
        config=config_from_env(sdk,env)
        if config.get("region")!=DEFAULT_REGION:
            return {"status":"blocked","reason":"host-region-unverified"}
        host=find(sdk,config)
        wrapper=root/"host/registered-backend-staging.py"
        if not wrapper.is_file() or wrapper.is_symlink():
            return {"status":"blocked","reason":"host-wrapper-source-unverified"}
        result=inspect(sdk,config,request,host,infra,source,digest,hashlib.sha256(wrapper.read_bytes()).hexdigest())
        if (not isinstance(result,dict) or set(result)!={"reader_sha","available_mib","disk_free_mib"}
                or not isinstance(result["reader_sha"],str) or not dispatch.SHA.fullmatch(result["reader_sha"])
                or type(result["available_mib"]) is not int or type(result["disk_free_mib"]) is not int
                or result["available_mib"]<1024 or result["disk_free_mib"]<2048):
            raise HostBlocked("host-admission-unverified")
        if not exact_source():
            return {"status":"blocked","reason":"source-not-exact-main"}
        receipt={"status":"verified",**result}
    except HostBlocked as exc:
        receipt={"status":"blocked","reason":host_reason(str(exc))}
        if isinstance(exc,ExistingBackend) and valid_root_observation(exc.observation):
            # Keep the first-admission status blocked even though the separate
            # read-only existing-runtime projection is independently verified.
            if exact_source():
                receipt['root_observation']=exc.observation
        if PROJECT=='tactical-shadowops' and receipt['reason']=='host-existing-backend-requires-update-admission':
            # Existing state is never a first-deploy grant. Independently
            # observe the fixed private HTTP endpoints without sudo or secrets.
            fence()
            if exact_source():
                try:
                    runtime=runtime_inspect(sdk,config,request,host,source)
                    if not exact_source() or not valid_runtime_observation(runtime):raise ValueError()
                except Exception:
                    runtime={'status':'blocked','reason':'runtime-observation-unverified'}
                receipt['runtime_observation']=runtime
            else:
                receipt['runtime_observation']={'status':'blocked','reason':'runtime-observation-unverified'}
    except Exception:
        receipt={"status":"blocked","reason":"host-admission-unverified"}
    fence()
    return receipt


def valid_root_observation(value):
    expected={'status':'observed','first_receipt_verified':True,'image_digest_verified':True,
              'runtime_projection':'matched','ready':True,'image_attested':True,
              'writes':0,'deployment_authorized':False,'publication_authorized':False}
    return (isinstance(value,dict) and set(value)==set(expected)
            and all(type(value[k]) is type(v) and value[k]==v for k,v in expected.items()))


def valid_runtime_observation(value):
    if not isinstance(value,dict):return False
    if value.get('status')=='blocked':return value=={'status':'blocked','reason':'runtime-observation-unverified'}
    return (set(value)=={'status','ready','release_matches','guest_denied','writes','image_digest_verified','publication_authorized'}
        and value.get('status')=='observed' and all(type(value[k]) is bool for k in ('ready','release_matches','guest_denied'))
        and type(value['writes']) is int and value['writes']==0 and value['image_digest_verified'] is False
        and value['publication_authorized'] is False)


def observe(env, *, admit=admitted, image=image_observation, custody=custody_observation, host=host_observation, root=onboarding.ROOT):
    request, infra, source = phase("owner-source-admission",lambda:admit(env))
    descriptor = phase("descriptor",lambda:onboarding.catalog(root)[PROJECT])
    if (descriptor["backend"].get("provider") != "oci-a1"
            or descriptor["backend"].get("rollout") != "deferred"
            or descriptor["persistence"].get("database") != DATABASE
            or descriptor["environment"] != "staging"
            or descriptor["identity"]["audience"] != AUDIENCE):
        raise PlanBlocked("descriptor")
    missing=[key for key in PRIVATE_REQUIRED if not env.get(key)]
    missing.extend(key for key in PRESENCE_REQUIRED if env.get(key+"_PRESENT")!="true")
    candidate = phase("signed-image",lambda:image(source))
    runtime = phase("runtime-plan",lambda:backend.summary(PROJECT, root=root))

    def fence():
        if phase("source-fence",lambda:admit(env)) != (request, infra, source):
            raise PlanBlocked("source-fence")

    metadata={"mongo_custody":"not-observed","identity_custody":"not-observed"}
    if not any(key in missing for key in PRIVATE_REQUIRED) and candidate.get("status")=="image-attested":
        if not DIGEST.fullmatch(candidate.get("digest","")):
            raise PlanBlocked("signed-image")
        metadata=phase("custody-observation",lambda:custody(env,request,fence,root=root))
        if (set(metadata)!={"mongo_custody","identity_custody"}
                or metadata["mongo_custody"] not in ("absent","metadata-exact")
                or metadata["identity_custody"] not in (("not-used",) if backend.PROFILES[PROJECT]==backend.SAVE_PROFILE else ("absent","present"))):
            raise PlanBlocked("custody-receipt")
    host_plan={"status":"not-observed"}
    if candidate.get("status")=="image-attested":
        if candidate.get("source_lineage")!="exact-main":
            host_plan={"status":"not-observed","reason":"source-not-exact-main"}
        elif not any(key in missing for key in PRIVATE_REQUIRED):
            host_plan=phase("host-observation",lambda:host(env,request,infra,source,candidate["digest"],fence,root=root))
            if not isinstance(host_plan,dict) or host_plan.get("status") not in ("verified","blocked"):
                raise PlanBlocked("host-receipt-unverified")
            if host_plan["status"]=="verified":
                if (set(host_plan)!={"status","reader_sha","available_mib","disk_free_mib"}
                        or not isinstance(host_plan["reader_sha"],str) or not dispatch.SHA.fullmatch(host_plan["reader_sha"])
                        or type(host_plan["available_mib"]) is not int or type(host_plan["disk_free_mib"]) is not int
                        or host_plan["available_mib"]<1024 or host_plan["disk_free_mib"]<2048):
                    raise PlanBlocked("host-receipt-unverified")
            else:
                fields=set(host_plan)
                if (not {"status","reason"}<=fields or not fields<={"status","reason","runtime_observation","root_observation"}
                        or host_reason(host_plan["reason"])!=host_plan["reason"]):
                    raise PlanBlocked("host-receipt-unverified")
                if "root_observation" in host_plan and (host_plan["reason"]!="host-existing-backend-requires-update-admission"
                        or not valid_root_observation(host_plan["root_observation"])):
                    raise PlanBlocked("host-receipt-unverified")
                if "runtime_observation" in host_plan and (PROJECT!='tactical-shadowops' or host_plan["reason"]!="host-existing-backend-requires-update-admission"
                        or not valid_runtime_observation(host_plan["runtime_observation"])):
                    raise PlanBlocked("host-receipt-unverified")
    fence()
    return {"request_id": request, "infra_sha": infra, "source_sha": source, "project": PROJECT,
            "environment": "staging", "image": candidate, "runtime_plan": runtime,
            "missing_configuration_names": missing, **metadata,
            "mongo_privileges_verified": False, "oci_wrapper_verified": host_plan["status"]=="verified",
            "host_plan":host_plan,
            "tunnel_ownership_verified": False, "identity_custody_verified": False,
            "provisioning_authorized": False, "writes": 0}



def main():
    try:
        result = observe(os.environ)
        print("REGISTERED_BACKEND_PLAN " + json.dumps(result, sort_keys=True))
        # A plan may succeed with blockers: its explicit flags never authorize writes.
        return 0
    except PlanBlocked as exc:
        print("REGISTERED_BACKEND_PLAN_BLOCKED phase="+str(exc), file=sys.stderr)
        return 1
    except Exception:
        print("REGISTERED_BACKEND_PLAN_BLOCKED phase=unverified", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
