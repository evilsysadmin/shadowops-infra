#!/usr/bin/env python3
"""Create-only dedicated staging lifecycle writer after a real v3 backup.

No live runtime change or account mutation. The exact owner-issued refresh
receipt is validated before any provider mutation; candidate custody is
read-only and never copied into the writer's independent Vault secret.
"""
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
from pathlib import Path
import sys
import time
from urllib.parse import quote

import staging_dispatch as dispatch
import identity_staging_lifecycle_candidate as evidence
import identity_staging_lifecycle_principals as principals
from identity_staging_lifecycle_candidate_bundle import (
    canonical, validate_bundle, require, NONCE, PASSWORD,
)
from identity_staging_atlas import DATABASE
from project_registered_backend import valid_mongo_uri

CONFIRM="CREATE_STAGING_LIFECYCLE_WRITER"
ACTION="identity-lifecycle-role-writer"
ROLE="shadowops_identity_staging_lifecycle_writer"
HEX=re.compile(r"[a-f0-9]{64}\Z")
WORKFLOW_PATH=".github/workflows/identity-staging-lifecycle-v3.yml"
BOT_ID=41898282
ARTIFACT="identity-lifecycle-v3-receipt"


class WriterBlocked(ValueError): pass


def phase(name,call):
    try:return call()
    except WriterBlocked:raise
    except Exception:raise WriterBlocked(name) from None


def check_phase(name,condition):
    if not condition:raise WriterBlocked(name)


def timestamp(raw):
    result=dt.datetime.fromisoformat(raw.replace("Z","+00:00"))
    require(result.utcoffset()==dt.timedelta(0))
    return result


def same_repo(value):
    return isinstance(value,dict) and value.get("id")==dispatch.REPO_ID and value.get("full_name")==dispatch.REPO


def immutable_owner(comment,issue,request,body):
    prefix="repos/"+dispatch.REPO
    require(comment["id"]==int(request) and dispatch.owner(comment["user"])
            and comment["author_association"]=="OWNER"
            and comment["issue_url"]=="https://api.github.com/"+prefix+"/issues/"+issue
            and comment["created_at"]==comment["updated_at"] and comment["body"]==body)
    return timestamp(comment["created_at"])


def admitted(env,*,now=None,call=dispatch.gh):
    dispatch.check_context(env,"workflow_dispatch")
    request,issue,infra,reader,run,digest=(env.get(key,"") for key in
        ("REQUEST_ID","DISPATCH_ISSUE","INFRA_SHA","READER_SHA","EVIDENCE_RUN","BACKUP_SHA256"))
    require(dispatch.NUMBER.fullmatch(request) and dispatch.NUMBER.fullmatch(issue)
            and infra==env["GITHUB_SHA"] and dispatch.SHA.fullmatch(reader)
            and dispatch.NUMBER.fullmatch(run) and HEX.fullmatch(digest)
            and env.get("CONFIRM")==CONFIRM and env.get("CANDIDATE_ENABLED")=="true"
            and env.get("GITHUB_ACTOR")=="github-actions[bot]" and env.get("GITHUB_TRIGGERING_ACTOR")=="github-actions[bot]")
    prefix="repos/"+dispatch.REPO
    current=call(prefix+"/issues/"+issue)
    require(current["state"]=="open" and "pull_request" not in current
            and str(current["number"])==issue and dispatch.owner(current["user"])
            and current["author_association"]=="OWNER")
    created=immutable_owner(call(prefix+"/issues/comments/"+request),issue,request,
          f"/shadowops staging {ACTION} {infra} {reader} {run} {digest}")
    require(dt.timedelta(0)<=(now or dt.datetime.now(dt.timezone.utc))-created<=dt.timedelta(hours=2))
    require(call(prefix+"/git/ref/heads/main")["object"]["sha"]==infra)
    return request,issue,infra,reader,run,digest


def read_receipt(*,directory=None):
    """Read only the fixed, bounded file from the admitted artifact."""
    directory=Path(directory) if directory is not None else Path(os.environ["RUNNER_TEMP"])/ARTIFACT
    require(stat.S_ISDIR(directory.lstat().st_mode) and {p.name for p in directory.iterdir()}=={"receipt.txt"})
    fd=os.open(directory/"receipt.txt",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        meta=os.fstat(fd)
        require(stat.S_ISREG(meta.st_mode) and meta.st_nlink==1 and 0<meta.st_size<=1024)
        with os.fdopen(fd,"rb",closefd=False) as stream:
            raw=stream.read(1025)
        require(len(raw)==meta.st_size)
        return raw.decode("ascii")
    finally:os.close(fd)


def verify_metadata(admission,*,now=None,call=dispatch.gh,sources=evidence.source_admission):
    request,issue,infra,reader,run_id,digest=admission
    instant=now or dt.datetime.now(dt.timezone.utc)
    prefix="repos/"+dispatch.REPO
    run=phase("backup-run-read",lambda:call(prefix+"/actions/runs/"+run_id))
    title=re.fullmatch(r"Identity lifecycle v3 refresh ([1-9][0-9]{0,18})",run.get("display_title",""))
    check_phase("backup-run-metadata",title is not None and run.get("id")==int(run_id) and run.get("path")==WORKFLOW_PATH
            and run.get("head_branch")=="main" and run.get("event")=="workflow_dispatch"
            and run.get("status")=="completed" and run.get("conclusion")=="success"
            and run.get("run_attempt")==1 and same_repo(run.get("repository")) and same_repo(run.get("head_repository")))
    for name in ("actor","triggering_actor"):
        check_phase("backup-run-actor",run[name].get("login")=="github-actions[bot]" and run[name].get("id")==BOT_ID)
    refresh_id=title.group(1)
    prior=run.get("head_sha")
    check_phase("backup-run-sha",dispatch.SHA.fullmatch(prior))
    # Prior workflow and installed readers must both remain trusted ancestor
    # bytes; controller-only advances are fine, changed readers require new evidence.
    phase("backup-reader-ancestry",lambda:sources(reader,infra))
    phase("backup-run-ancestry",lambda:sources(prior,infra))
    stamp=phase("backup-owner-comment",lambda:immutable_owner(call(prefix+"/issues/comments/"+refresh_id),issue,refresh_id,
                          f"/shadowops staging identity-lifecycle-v3-refresh {prior} {reader}"))
    created=timestamp(run["created_at"])
    check_phase("backup-owner-time",stamp<=created<=instant and created-stamp<=dt.timedelta(minutes=15))
    jobs=phase("backup-jobs-read",lambda:call(prefix+"/actions/runs/"+run_id+"/jobs?per_page=100"))
    check_phase("backup-jobs-count",jobs.get("total_count")==2 and isinstance(jobs.get("jobs"),list) and len(jobs["jobs"])==2)
    check_phase("backup-jobs-names",{job.get("name") for job in jobs["jobs"]}=={"contracts","evidence"})
    for job in jobs["jobs"]:
        check_phase("backup-job-metadata",job.get("run_id")==int(run_id) and job.get("head_sha")==prior and job.get("run_attempt")==1
                and job.get("conclusion")=="success" and job.get("status")=="completed")
    job=next(job for job in jobs["jobs"] if job["name"]=="evidence")
    finished=timestamp(job["completed_at"])
    check_phase("backup-freshness",created<=finished<=instant and instant-finished<=dt.timedelta(hours=24))
    artifacts=phase("backup-artifacts-read",lambda:call(prefix+"/actions/runs/"+run_id+"/artifacts?per_page=100"))
    check_phase("backup-artifact-count",artifacts.get("total_count")==1
                and isinstance(artifacts.get("artifacts"),list) and len(artifacts["artifacts"])==1)
    artifact=artifacts["artifacts"][0]
    binding=artifact.get("workflow_run") or {}
    check_phase("backup-artifact-metadata",artifact.get("name")==ARTIFACT and artifact.get("expired") is False
                and type(artifact.get("id")) is int and artifact["id"]>0
                and type(artifact.get("size_in_bytes")) is int and 0<artifact["size_in_bytes"]<=4096
                and dispatch.DIGEST.fullmatch(artifact.get("digest",""))
                and binding.get("id")==int(run_id) and binding.get("repository_id")==dispatch.REPO_ID
                and binding.get("head_repository_id")==dispatch.REPO_ID and binding.get("head_branch")=="main"
                and binding.get("head_sha")==prior)
    check_phase("backup-artifact-time",created<=timestamp(artifact["created_at"])<=finished<=instant
                and timestamp(artifact["expires_at"])>instant)
    exact=f"STAGING_DISPATCH_LIFECYCLE_V3_VERIFIED request_id={refresh_id} infra_sha={prior} reader_sha={reader} mode=refresh backup_sha256={digest}"
    return {"run_id":run_id,"reader_sha":reader,"backup_sha256":digest,
            "artifact_id":artifact["id"],"artifact_digest":artifact["digest"],"exact_receipt":exact}


def verify_backup(admission,*,metadata=verify_metadata,receipt=read_receipt,**kwargs):
    proof=metadata(admission,**kwargs)
    expected=proof.pop("exact_receipt")
    raw=phase("backup-artifact-content",receipt)
    check_phase("backup-artifact-receipt",raw==expected+"\n")
    return proof


class WriterVault(principals.CandidateVault):
    name="identity-staging-lifecycle-v3-writer"
    tags={"application":"shadowops-identity","environment":"staging",
          "managed-by":"shadowops-infra","purpose":"lifecycle-v3-writer"}
    description="ShadowOps staging Identity lifecycle writer (not active)"
    retry_prefix="identity-staging-lifecycle-v3-writer:"


def validate_writer(bundle,target,candidate,old_names):
    require(isinstance(bundle,dict) and set(bundle)=={"schema","environment","project_id","host","cluster",
            "candidate_sha256","nonce","credentials"} and type(bundle["schema"]) is int and bundle["schema"]==1
            and bundle["environment"]=="staging" and all(bundle.get(k)==v for k,v in target.items())
            and bundle["candidate_sha256"]==hashlib.sha256(canonical(candidate)).hexdigest()
            and isinstance(bundle["nonce"],str) and NONCE.fullmatch(bundle["nonce"])
            and isinstance(bundle["credentials"],dict) and set(bundle["credentials"])=={"writer"})
    row=bundle["credentials"]["writer"]
    require(isinstance(row,dict) and set(row)=={"username","password"}
            and row["username"]=="shadowops_id_stg_v3_writer_"+bundle["nonce"]
            and row["username"] not in old_names
            and isinstance(row["password"],str) and PASSWORD.fullmatch(row["password"])
            and row["username"] not in {v["username"] for v in candidate["credentials"].values()}
            and row["password"] not in {v["password"] for v in candidate["credentials"].values()})
    return bundle


def make_writer(target,candidate,old_names):
    nonce=secrets.token_hex(12)
    return validate_writer({"schema":1,"environment":"staging",**target,
        "candidate_sha256":hashlib.sha256(canonical(candidate)).hexdigest(),"nonce":nonce,
        "credentials":{"writer":{"username":"shadowops_id_stg_v3_writer_"+nonce,
                                  "password":secrets.token_urlsafe(32)}}},target,candidate,old_names)


def private_writer_uri(bundle):
    row=bundle["credentials"]["writer"]
    value="mongodb+srv://"+quote(row["username"],safe="")+":"+quote(row["password"],safe="")+"@"+bundle["host"]+"/"+DATABASE+"?tls=true&authSource=admin"
    require(valid_mongo_uri(value,DATABASE))
    return value


def ensure(client,project,uris,candidate_store,writer_store,*,fence,pause=time.sleep):
    prefix="/api/atlas/v2/groups/"+project+"/databaseUsers"
    def path(row):return prefix+"/admin/"+quote(row["username"],safe="")
    fence()
    target,old_names,old_users=principals.binding(client,project,uris)
    candidate=validate_bundle(candidate_store.load(),target,old_names)
    def recheck():
        fence()
        require(principals.binding(client,project,uris)==(target,old_names,old_users))
        observed=validate_bundle(candidate_store.load(),target,old_names)
        require(hmac.compare_digest(canonical(candidate),canonical(observed)))
        for kind,row in candidate["credentials"].items():
            principals.verify_user(client.request("GET",path(row)),candidate,kind)
    recheck()
    writer=writer_store.load()
    custody_created=writer is None
    if writer is None:
        writer=make_writer(target,candidate,old_names)
        require(client.request("GET",path(writer["credentials"]["writer"]),allow_missing=True) is None)
        recheck()
        writer_store.create(writer)
    writer=validate_writer(writer,target,candidate,old_names)
    def custody():
        observed=validate_writer(writer_store.load(),target,candidate,old_names)
        require(hmac.compare_digest(canonical(writer),canonical(observed)))
    custody()
    row=writer["credentials"]["writer"]
    current=client.request("GET",path(row),allow_missing=True)
    created=current is None
    if created:
        recheck()
        custody()
        require(client.request("GET",path(row),allow_missing=True) is None)
        fence()
        client.request("POST",prefix,{"databaseName":"admin","groupId":project,
            "username":row["username"],"password":row["password"],
            "roles":[{"databaseName":"admin","roleName":ROLE}],
            "scopes":[{"name":target["cluster"],"type":"CLUSTER"}],
            "labels":principals.tags(writer,"writer")})
    else:
        principals.verify_user(current,writer,"writer",role=ROLE)
    for attempt in range(30):
        current=client.request("GET",path(row),allow_missing=True)
        if current is not None:
            principals.verify_user(current,writer,"writer",role=ROLE)
            break
        if attempt==29:raise ValueError("writer readback unavailable")
        pause(2)
    recheck();custody()
    principals.verify_user(client.request("GET",path(row)),writer,"writer",role=ROLE)
    return {"writer":"metadata-exact","writes":int(created)+int(custody_created),
            "vault_custody":"created" if custody_created else "preserved",
            "existing_assignments_changed":False,"effective_privileges_verified":False,
            "account_mutation_authorized":False,"activation_authorized":False}


def run(env,sdk,*,admit=admitted,proof=verify_backup,factory=principals.manager.Client,
        candidate_vault=principals.CandidateVault,writer_vault=WriterVault):
    from oci_control_plane import config_from_env, NEEDED
    admission=phase("owner-admission",lambda:admit(env))
    receipt=phase("backup-evidence-admission",lambda:proof(admission))
    request,_,infra,_,_,_=admission
    missing=[key for key in (*principals.roleplan.KEYS,*NEEDED) if not env.get(key)]
    if missing:return {"status":"missing-writer-configuration","writes":0}
    def fence():require(admit(env)==admission)
    config=phase("oci-configuration",lambda:config_from_env(sdk,env))
    client=phase("atlas-configuration",lambda:factory(env["ATLAS_API_PUBLIC_KEY"],env["ATLAS_API_PRIVATE_KEY"]))
    uris=[env[key] for key in principals.roleplan.URI_KEYS]
    project=env["IDENTITY_ATLAS_PROJECT_ID"]
    phase("atlas-binding",lambda:principals.binding(client,project,uris))
    candidate_store=phase("candidate-vault-binding",lambda:candidate_vault(sdk,config,request))
    writer_store=phase("writer-vault-binding",lambda:writer_vault(sdk,config,request))
    result=phase("writer-custody-or-principal-unverified",lambda:ensure(
        client,project,uris,candidate_store,writer_store,fence=fence))
    fence()
    return {"status":"writer-prepared","request_id":request,"infra_sha":infra,"backup_evidence":receipt,**result}


def main():
    try:
        if sys.argv[1:]==["admit-artifact"]:
            admission=phase("owner-admission",lambda:admitted(os.environ))
            proof=verify_metadata(admission)
            print("STAGING_LIFECYCLE_BACKUP_ARTIFACT_ADMITTED run_id="+proof["run_id"]+
                  " artifact_id="+str(proof["artifact_id"]))
            return 0
        require(sys.argv[1:]==[])
        import oci
        result=run(os.environ,oci)
        print("STAGING_LIFECYCLE_WRITER "+json.dumps(result,sort_keys=True))
        return 0 if result["status"]=="writer-prepared" else 1
    except WriterBlocked as exc:
        print("STAGING_LIFECYCLE_WRITER_BLOCKED stage="+str(exc),file=sys.stderr)
        return 1
    except Exception:
        print("STAGING_LIFECYCLE_WRITER_BLOCKED stage=unverified; inspect before retry",file=sys.stderr)
        return 1


if __name__=="__main__":raise SystemExit(main())
