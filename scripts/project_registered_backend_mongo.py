#!/usr/bin/env python3
"""Create-only dedicated staging game DB principal and private Vault custody.

The only admitted project is a reviewed registered backend. This is not a
deployment, DNS operation, database migration or effective-privilege proof.
No existing Mongo principal is rotated, adopted, deleted or reassigned.
"""
import base64
import datetime as dt
from functools import lru_cache
import hmac
import json
import os
import re
import secrets
import sys
import time
from urllib.parse import quote, urlsplit

import project_onboarding as onboarding
import project_registered_backend as backend
import project_registered_backend_plan as plan
import staging_dispatch as dispatch
from identity_staging_atlas import _connection
from identity_staging_atlas_provision import validate_inputs
from identity_staging_atlas_role_manager import Client
from identity_staging_lifecycle_candidate_bundle import canonical, NONCE, PASSWORD, CLUSTER
from identity_staging_lifecycle_principals import CandidateVault
from identity_staging_lifecycle_role_plan import URI_KEYS

PROJECT=backend.controlled_project(os.environ)
# Fixed reviewed database, principal prefix and Vault label for each project.
TARGETS={"tactics-of-matthias":("shadowops_tactics_staging","tactics","shadowops_tactics_stg_"),
         "tactical-shadowops":("shadowops_tactical_staging","tactical","shadowops_tactical_stg_")}
DATABASE,AUDIENCE,PRINCIPAL=TARGETS[PROJECT]
SAVE=backend.PROFILES[PROJECT]==backend.SAVE_PROFILE
ACTION="backend-mongo-prepare"
CONFIRM="CREATE_REGISTERED_STAGING_MONGO_CANDIDATE"
BACKUP_ACTION="backend-backup-prepare"
BACKUP_CONFIRM="CREATE_REGISTERED_STAGING_BACKUP_READER"
BACKUP_INSPECT_ACTION="backend-backup-inspect"
BACKUP_INSPECT_CONFIRM="OBSERVE_REGISTERED_STAGING_BACKUP_READER"


class MongoBlocked(ValueError): pass


class PhaseBlocked(MongoBlocked): pass


def phase(name,call):
    try:return call()
    except PhaseBlocked:raise
    except Exception:raise PhaseBlocked(name) from None


def require(ok):
    if not ok: raise MongoBlocked("Registered staging Mongo candidate blocked")


def review(project,root=onboarding.ROOT):
    require(project==PROJECT)
    spec=backend.target(project,root)
    require(spec["environment"]=="staging"
            and spec["database"]==DATABASE
            and spec["source_repository"]=="evilsysadmin/"+PROJECT
            and spec["audience"]==AUDIENCE)
    return spec


def binding(client,project_id,anchors):
    """Match the existing staging SRV host to a unique Atlas project cluster."""
    require(isinstance(project_id,str) and re.fullmatch(r"[a-f0-9]{24}",project_id))
    normalized=validate_inputs(*anchors)
    pairs=[_connection(uri) for uri in normalized]
    host=pairs[0][0]
    old_names={user for _,user in pairs}
    require(len(old_names)==3 and {h for h,_ in pairs}=={host})
    prefix="/api/atlas/v2/groups/"+project_id
    rows=client.request("GET",prefix+"/clusters")
    require(isinstance(rows,dict) and isinstance(rows.get("results"),list)
            and type(rows.get("totalCount")) is int
            and rows["totalCount"]==len(rows["results"]))
    matches=[]
    for row in rows["results"]:
        require(isinstance(row,dict))
        srv=urlsplit((row.get("connectionStrings") or {}).get("standardSrv",""))
        if srv.scheme=="mongodb+srv" and srv.hostname==host: matches.append(row)
    require(len(matches)==1 and matches[0].get("groupId",project_id)==project_id
            and isinstance(matches[0].get("name"),str) and CLUSTER.fullmatch(matches[0]["name"]))
    # Anchor identities really exist in this project; re-observe their role
    # and scope metadata after the create, without receiving their passwords.
    old=[]
    for name in sorted(old_names):
        current=client.request("GET",prefix+"/databaseUsers/admin/"+quote(name,safe=""))
        require(isinstance(current,dict) and current.get("username")==name
                and current.get("databaseName")=="admin"
                and current.get("groupId",project_id)==project_id
                and isinstance(current.get("roles"),list) and current["roles"])
        old.append(canonical({key:current.get(key) for key in ("username","databaseName","roles","scopes",
                                "awsIAMType","ldapAuthType","oidcAuthType","x509Type","deleteAfterDate")}))
    return {"project_id":project_id,"host":host,"cluster":matches[0]["name"]},old_names,old


def validate(bundle,target,spec,old_names):
    require(isinstance(target,dict) and set(target)=={"project_id","host","cluster"}
            and isinstance(target["project_id"],str) and re.fullmatch(r"[a-f0-9]{24}",target["project_id"])
            and isinstance(target["host"],str) and re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,253}\.mongodb\.net",target["host"])
            and ".." not in target["host"] and isinstance(target["cluster"],str) and CLUSTER.fullmatch(target["cluster"]))
    require(isinstance(bundle,dict) and set(bundle)=={"schema","environment","project","database","project_id",
            "host","cluster","nonce","credential"}|({"save_service_credential"} if SAVE else set()) and type(bundle["schema"]) is int and bundle["schema"]==1
            and bundle["environment"]=="staging" and bundle["project"]==spec["project"]
            and bundle["database"]==spec["database"] and all(bundle.get(k)==v for k,v in target.items())
            and isinstance(bundle["nonce"],str) and NONCE.fullmatch(bundle["nonce"]))
    if SAVE:
        # Shared only by the edge Worker and the private save service.
        require(isinstance(bundle["save_service_credential"],str)
                and backend.SAVE_CREDENTIAL.fullmatch(bundle["save_service_credential"]))
    row=bundle["credential"]
    require(isinstance(row,dict) and set(row)=={"username","password"}
            and row["username"]==PRINCIPAL+bundle["nonce"]
            and row["username"] not in old_names
            and isinstance(row["password"],str) and PASSWORD.fullmatch(row["password"]))
    require(backend.valid_mongo_uri(private_uri(bundle),spec["database"]))
    return bundle


def make_bundle(target,spec,old_names):
    nonce=secrets.token_hex(12)
    return validate({"schema":1,"environment":"staging","project":spec["project"],"database":spec["database"],
        **target,"nonce":nonce,"credential":{"username":PRINCIPAL+nonce,
        "password":secrets.token_urlsafe(32)},
        **({"save_service_credential":"tsc1_"+secrets.token_urlsafe(32)} if SAVE else {})},target,spec,old_names)


def private_uri(bundle):
    row=bundle["credential"]
    return ("mongodb+srv://"+quote(row["username"],safe="")+":"+quote(row["password"],safe="")+"@"+
            bundle["host"]+"/"+bundle["database"]+"?tls=true&authSource=admin&retryWrites=true&w=majority")


def labels(bundle):
    return [{"key":"managed-by","value":"shadowops-infra"},{"key":"environment","value":"staging"},
            {"key":"project","value":bundle["project"]},{"key":"candidate","value":bundle["nonce"]}]


def exact_user(row,bundle):
    require(isinstance(row,dict) and row.get("username")==bundle["credential"]["username"]
            and row.get("databaseName")=="admin" and row.get("groupId",bundle["project_id"])==bundle["project_id"]
            and row.get("scopes")==[{"name":bundle["cluster"],"type":"CLUSTER"}]
            and all(row.get(key,"NONE")=="NONE" for key in ("awsIAMType","ldapAuthType","oidcAuthType","x509Type"))
            and not row.get("deleteAfterDate"))
    roles=row.get("roles")
    require(isinstance(roles,list) and len(roles)==1 and isinstance(roles[0],dict)
            and not set(roles[0])-{"databaseName","roleName","collectionName"}
            and not roles[0].get("collectionName")
            and roles[0].get("databaseName")==bundle["database"] and roles[0].get("roleName")=="readWrite")
    observed=row.get("labels")
    require(isinstance(observed,list) and len(observed)==len(labels(bundle))
            and all(isinstance(item,dict) and set(item)=={"key","value"} for item in observed)
            and {tuple(sorted(item.items())) for item in observed}=={tuple(sorted(item.items())) for item in labels(bundle)})


class GameMongoVault(CandidateVault):
    """Fixed create-only game custody using the existing adopted A1 Vault."""
    name="shadowops-"+AUDIENCE+"-staging-mongo-candidate"
    tags={"application":"shadowops-"+AUDIENCE,"environment":"staging","managed-by":"shadowops-infra","purpose":"mongo-candidate"}
    description="ShadowOps "+AUDIENCE.capitalize()+" staging dedicated Mongo principal candidate"
    retry_prefix="shadowops-"+AUDIENCE+"-staging-mongo-candidate:"


def read_verified_candidate(client,project_id,anchors,store,*,fence,project=PROJECT,root=onboarding.ROOT):
    """Read only: return private candidate for a trusted controller, or None.

    Exact Atlas metadata and fixed Vault bytes are independently rechecked;
    no creation, authentication, password reset, or deployed-state assertion.
    """
    from identity_staging_lifecycle_role_plan import ReadOnly
    client=ReadOnly(client)
    spec=review(project,root)
    fence()
    target,old_names,old=phase("mongo-atlas-binding",lambda:binding(client,project_id,anchors))
    bundle=phase("mongo-vault-read",store.load)
    if bundle is not None:
        bundle=phase("mongo-bundle-admission",lambda:validate(bundle,target,spec,old_names))
        path="/api/atlas/v2/groups/"+project_id+"/databaseUsers/admin/"+quote(bundle["credential"]["username"],safe="")
        phase("mongo-user-metadata",lambda:exact_user(client.request("GET",path),bundle))
    fence()
    phase("mongo-atlas-recheck",lambda:require(binding(client,project_id,anchors)==(target,old_names,old)))
    observed=phase("mongo-vault-recheck",store.load)
    if bundle is None:
        phase("mongo-vault-recheck",lambda:require(observed is None))
    else:
        phase("mongo-vault-recheck",lambda:require(hmac.compare_digest(canonical(bundle),canonical(validate(observed,target,spec,old_names)))))
        phase("mongo-user-metadata",lambda:exact_user(client.request("GET",path),bundle))
    fence()
    return bundle


def ensure(client,project_id,anchors,store,*,fence,project=PROJECT,root=onboarding.ROOT,pause=time.sleep):
    spec=review(project,root)
    fence()
    target,old_names,old=binding(client,project_id,anchors)
    prefix="/api/atlas/v2/groups/"+project_id+"/databaseUsers"
    def path(bundle):return prefix+"/admin/"+quote(bundle["credential"]["username"],safe="")
    def recheck():
        fence()
        require(binding(client,project_id,anchors)==(target,old_names,old))
    bundle=phase("custody-read",store.load)
    custody_created=bundle is None
    if bundle is None:
        bundle=make_bundle(target,spec,old_names)
        require(client.request("GET",path(bundle),allow_missing=True) is None)
        recheck()
        phase("custody-create-unverified",lambda:store.create(bundle))
    bundle=phase("custody-admission",lambda:validate(bundle,target,spec,old_names))
    def custody():
        observed=validate(store.load(),target,spec,old_names)
        require(hmac.compare_digest(canonical(bundle),canonical(observed)))
    custody()
    current=client.request("GET",path(bundle),allow_missing=True)
    created=False
    if current is None:
        recheck()
        custody()
        require(client.request("GET",path(bundle),allow_missing=True) is None)
        fence()
        row=bundle["credential"]
        # The only Atlas write. Built-in readWrite on the one reviewed
        # staging DB, scoped to the one existing named cluster.
        phase("atlas-create-unverified",lambda:client.request("POST",prefix,{"databaseName":"admin","groupId":project_id,"username":row["username"],
            "password":row["password"],"roles":[{"databaseName":spec["database"],"roleName":"readWrite"}],
            "scopes":[{"name":target["cluster"],"type":"CLUSTER"}],"labels":labels(bundle)}))
        created=True
    else:exact_user(current,bundle)
    for attempt in range(30):
        current=client.request("GET",path(bundle),allow_missing=True)
        if current is not None:
            exact_user(current,bundle)
            break
        if attempt==29:raise MongoBlocked("Registered game principal readback unavailable")
        pause(2)
    recheck()
    custody()
    exact_user(client.request("GET",path(bundle)),bundle)
    return {"project":project,"environment":"staging","database":spec["database"],
            "vault_custody":"created" if custody_created else "preserved","principal":"metadata-exact",
            "writes":int(created)+int(custody_created),"existing_assignments_changed":False,
            "effective_privileges_verified":False,"deployment_authorized":False}


@lru_cache(maxsize=32)
def backup_source_equivalent(source, head, call):
    """Hosted-only immutable proof for the Tactical backup metadata operation.

    Reuse the installed release adapter's exact build recipe and bounded tree
    proof, but use the existing workflow token via fixed read-only GitHub routes.
    The cache contains only immutable source/head evidence for this process.
    Every admission independently re-reads current main; this is not a deploy grant.
    """
    from a1_registered_release_adapter import tactical_backend_equivalent, TACTICAL_BUILD_RECIPE
    require(PROJECT=="tactical-shadowops" and dispatch.SHA.fullmatch(source)
            and dispatch.SHA.fullmatch(head) and source!=head)
    repo="repos/evilsysadmin/tactical-shadowops"
    api="https://api.github.com/"+repo
    raw="https://raw.githubusercontent.com/evilsysadmin/tactical-shadowops/"+source+"/"
    routes={api+"/compare/"+source+"..."+head+"?per_page=1",
            api+"/git/trees/"+source+"?recursive=1",api+"/git/trees/"+head+"?recursive=1"}
    def get(url,limit):
        require(type(limit) is int and limit in (65536,2*1024*1024))
        if url in routes:
            require(limit==2*1024*1024)
            data=json.dumps(call(url.removeprefix("https://api.github.com/")),
                            separators=(",",":")).encode()
        elif url.startswith(raw) and url.removeprefix(raw) in TACTICAL_BUILD_RECIPE:
            require(limit==65536)
            path=url.removeprefix(raw)
            row=call(repo+"/contents/"+path+"?ref="+source)
            require(isinstance(row,dict) and row.get("type")=="file" and row.get("path")==path
                    and row.get("encoding")=="base64" and type(row.get("size")) is int
                    and 0<row["size"]<=limit and isinstance(row.get("content"),str)
                    and len(row["content"])<=2*limit)
            data=base64.b64decode(row["content"].replace("\n",""),validate=True)
            require(len(data)==row["size"])
        else:
            raise MongoBlocked("backup source evidence route not admitted")
        require(0<len(data)<=limit)
        return data
    return tactical_backend_equivalent(backend.target(PROJECT),source,head,get=get)


def admitted(env,*,now=None,call=dispatch.gh,backup=False,inspection=False):
    require(type(backup) is bool and type(inspection) is bool and (not inspection or backup))
    require(not inspection or PROJECT=="tactical-shadowops")
    action,confirm=((BACKUP_INSPECT_ACTION,BACKUP_INSPECT_CONFIRM) if inspection else
                    (BACKUP_ACTION,BACKUP_CONFIRM) if backup else (ACTION,CONFIRM))
    dispatch.check_context(env,"workflow_dispatch")
    request,issue,infra,source=(env.get(key,"") for key in ("REQUEST_ID","DISPATCH_ISSUE","INFRA_SHA","SOURCE_SHA"))
    require(dispatch.NUMBER.fullmatch(request) and dispatch.NUMBER.fullmatch(issue)
            and infra==env["GITHUB_SHA"] and dispatch.SHA.fullmatch(source)
            and env.get("PROJECT")==PROJECT and env.get("CONFIRM")==confirm
            and env.get("GITHUB_ACTOR")=="github-actions[bot]" and env.get("GITHUB_TRIGGERING_ACTOR")=="github-actions[bot]")
    prefix="repos/"+dispatch.REPO
    current=call(prefix+"/issues/"+issue)
    comment=call(prefix+"/issues/comments/"+request)
    require(current["state"]=="open" and "pull_request" not in current and str(current["number"])==issue
            and dispatch.owner(current["user"]) and current["author_association"]=="OWNER"
            and comment["id"]==int(request) and dispatch.owner(comment["user"]) and comment["author_association"]=="OWNER"
            and comment["issue_url"]=="https://api.github.com/"+prefix+"/issues/"+issue
            and comment["created_at"]==comment["updated_at"]
            and comment["body"]==f"/shadowops staging {action} {PROJECT} {infra} {source}")
    created=dt.datetime.fromisoformat(comment["created_at"].replace("Z","+00:00"))
    require(dt.timedelta(0)<=(now or dt.datetime.now(dt.timezone.utc))-created<=dt.timedelta(hours=2))
    require(call(prefix+"/git/ref/heads/main")["object"]["sha"]==infra)
    repo=call("repos/evilsysadmin/"+PROJECT)
    require(repo.get("id")==review(PROJECT)["source_repository_id"] and repo.get("full_name")=="evilsysadmin/"+PROJECT
            and repo.get("default_branch")=="main" and repo.get("private") is False)
    head=call("repos/evilsysadmin/"+PROJECT+"/git/ref/heads/main")["object"]["sha"]
    # Only the dedicated Tactical backup principal/key preparation may use
    # the strict signed-backend-compatible proof. Legacy mutation paths and
    # every other project retain exact source. No provider write is authorized
    # by this proof alone; operate still requires the exact signed image.
    if backup and PROJECT=="tactical-shadowops" and head!=source:
        for _ in range(3):
            if head==source:
                break
            if inspection:
                require(plan.lineage.classify(PROJECT,source,head,call)=="backend-compatible-ancestor")
            else:
                require(backup_source_equivalent(source,head,call))
            observed=call("repos/evilsysadmin/"+PROJECT+"/git/ref/heads/main")["object"]["sha"]
            if observed==head:
                break
            head=observed
        else:
            require(False)
    else:
        require(head==source)
    return request,infra,source


def operate(env,sdk,*,admit=admitted,image=plan.image_observation,factory=Client,vault=GameMongoVault):
    from oci_control_plane import config_from_env, NEEDED
    request,infra,source=phase("owner-source-admission",lambda:admit(env))
    missing=[key for key in ("IDENTITY_ATLAS_PROJECT_ID","ATLAS_API_PUBLIC_KEY","ATLAS_API_PRIVATE_KEY",*URI_KEYS,*NEEDED)
             if not env.get(key)]
    if missing:raise PhaseBlocked("missing-staging-configuration")
    def fence():require(admit(env)==(request,infra,source))
    candidate=phase("signed-image-admission",lambda:image(source))
    if not (candidate.get("status")=="image-attested" and backend.DIGEST.fullmatch(candidate.get("digest",""))):
        raise PhaseBlocked("signed-image-admission")
    anchors=[env[key] for key in URI_KEYS]
    project_id=env["IDENTITY_ATLAS_PROJECT_ID"]
    client=factory(env["ATLAS_API_PUBLIC_KEY"],env["ATLAS_API_PRIVATE_KEY"])
    phase("atlas-binding",lambda:binding(client,project_id,anchors))
    store=phase("vault-binding",lambda:vault(sdk,config_from_env(sdk,env),request))
    result=phase("candidate-reconciliation",lambda:ensure(client,project_id,anchors,store,fence=fence))
    fence()
    return {"request_id":request,"infra_sha":infra,"source_sha":source,"image_digest":candidate["digest"],**result}


def main():
    try:
        import oci
        print("REGISTERED_BACKEND_MONGO_PREPARED "+json.dumps(operate(os.environ,oci),sort_keys=True))
        return 0
    except PhaseBlocked as exc:
        print("REGISTERED_BACKEND_MONGO_BLOCKED phase="+str(exc),file=sys.stderr)
        return 1
    except Exception:
        print("REGISTERED_BACKEND_MONGO_BLOCKED phase=unverified",file=sys.stderr)
        return 1


if __name__=="__main__":raise SystemExit(main())
