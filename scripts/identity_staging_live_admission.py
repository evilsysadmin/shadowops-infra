#!/usr/bin/env python3
"""Read-only admission of the live staging issuer from its actual owner upgrade.

No provider write, no mutable tag, no caller-supplied digest, no raw log read.
A legacy/manual image change without registered upgrade evidence fails closed.
"""
import datetime as dt
import os
import re
import subprocess
import sys

import portal_main_admission as github
import staging_dispatch as dispatch

REPO=dispatch.REPO
REPO_ID=dispatch.REPO_ID
WORKFLOW=".github/workflows/identity-staging-registered-upgrade.yml"
TITLE=re.compile(r"Identity staging upgrade ([1-9][0-9]{0,18})")
IMAGE="ghcr.io/evilsysadmin/shadowops-identity"
SIGNER=REPO+"/.github/workflows/identity-service.yml"
STEP="Admit original owner request, run fixed upgrade once and verify public release"

class Blocked(ValueError): pass

def require(condition):
    if not condition: raise Blocked("identity-upgrade-evidence-unverified")

def moment(value):return dt.datetime.fromisoformat(value.replace("Z","+00:00"))

def bot(row):
    return isinstance(row,dict) and row.get("login")=="github-actions[bot]" and row.get("id")==41898282

def ancestor(api,old,main):
    require(dispatch.SHA.fullmatch(old) and dispatch.SHA.fullmatch(main))
    if old==main:return
    cmp=api(f"repos/{REPO}/compare/{old}...{main}?per_page=1")
    require(cmp.get("status")=="ahead" and cmp.get("behind_by")==0 and type(cmp.get("ahead_by")) is int
            and cmp["ahead_by"]>0 and cmp.get("base_commit",{}).get("sha")==old
            and cmp.get("merge_base_commit",{}).get("sha")==old)

def verify_attestation(source,digest):
    require(dispatch.SHA.fullmatch(source) and dispatch.DIGEST.fullmatch(digest))
    subprocess.run(["gh","attestation","verify","oci://"+IMAGE+"@"+digest,"--owner","evilsysadmin",
        "--signer-workflow",SIGNER,"--source-ref","refs/heads/main","--source-digest",source],
        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=90,check=True)

def resolve(env,*,api=github.api,read=dispatch.identity_release,attest=verify_attestation):
    """Select the most recent actual successful owner upgrade, not a skipped job."""
    live=read()
    require(isinstance(live,dict) and set(live)=={"service","environment","source_sha"}
            and live["service"]=="shadowops-identity" and live["environment"]=="staging"
            and dispatch.SHA.fullmatch(live["source_sha"]))
    source=live["source_sha"]
    issue=env.get("DISPATCH_ISSUE","")
    require(dispatch.NUMBER.fullmatch(issue))
    prefix=f"repos/{REPO}"
    owner_issue=api(prefix+"/issues/"+issue)
    require(str(owner_issue.get("number"))==issue and owner_issue.get("state")=="open"
            and "pull_request" not in owner_issue and owner_issue.get("author_association")=="OWNER"
            and dispatch.owner(owner_issue["user"]))
    main=api(prefix+"/git/ref/heads/main")["object"]["sha"]
    ancestor(api,source,main)
    data=api(prefix+"/actions/workflows/identity-staging-registered-upgrade.yml/runs?event=workflow_dispatch&branch=main&status=success&per_page=30")
    rows=data.get("workflow_runs")
    require(isinstance(rows,list) and 0<len(rows)<=30 and type(data.get("total_count")) is int and data["total_count"]>=len(rows))
    dates=[moment(row["created_at"]) for row in rows]
    require(dates==sorted(dates,reverse=True))
    for run in rows:
        title=TITLE.fullmatch(run.get("display_title",""))
        require(title and type(run.get("id")) is int and run["id"]>0 and run.get("path")==WORKFLOW
                and run.get("event")=="workflow_dispatch" and run.get("head_branch")=="main"
                and type(run.get("run_attempt")) is int and run["run_attempt"]==1
                and run.get("status")=="completed" and run.get("conclusion")=="success"
                and run.get("repository",{}).get("id")==REPO_ID and run.get("head_repository",{}).get("id")==REPO_ID
                and bot(run.get("actor")) and bot(run.get("triggering_actor"))
                and dispatch.SHA.fullmatch(run.get("head_sha","")))
        jobs=api(prefix+f"/actions/runs/{run['id']}/attempts/1/jobs?per_page=100")
        values=jobs.get("jobs")
        require(isinstance(values,list) and jobs.get("total_count")==len(values) and len(values)<100)
        upgrades=[j for j in values if j.get("name")=="upgrade"]
        require(len(upgrades)==1 and upgrades[0].get("run_id")==run["id"] and upgrades[0].get("status")=="completed")
        if upgrades[0].get("conclusion")=="skipped":continue
        require(upgrades[0].get("conclusion")=="success")
        steps=[s for s in upgrades[0].get("steps",[]) if s.get("name")==STEP]
        require(len(steps)==1 and steps[0].get("status")=="completed" and steps[0].get("conclusion")=="success")
        contracts=[j for j in values if j.get("name")=="contracts"]
        require(len(contracts)==1 and contracts[0].get("run_id")==run["id"] and contracts[0].get("status")=="completed"
                and contracts[0].get("conclusion")=="success")
        request=title.group(1)
        comment=api(prefix+"/issues/comments/"+request)
        require(comment.get("id")==int(request) and comment.get("author_association")=="OWNER"
                and dispatch.owner(comment["user"]) and comment.get("issue_url")==f"https://api.github.com/{prefix}/issues/{issue}"
                and comment.get("created_at")==comment.get("updated_at"))
        match=dispatch.UPGRADE_COMMAND.fullmatch(comment.get("body",""))
        require(match is not None)
        infra,old,old_digest,new,digest=match.groups()
        require(infra==run["head_sha"] and new==source and old!=new and old_digest!=digest
                and moment(comment["created_at"])<=moment(run["created_at"])<=moment(run["updated_at"]))
        ancestor(api,infra,main)
        attest(source,digest)
        require(read()==live)
        return {"source_sha":source,"digest":digest,"upgrade_run":run["id"]}
    raise Blocked("identity-upgrade-evidence-unverified")

def main():
    try:
        value=resolve(os.environ)
        print("IDENTITY_STAGING_LIVE_ADMITTED source_sha="+value["source_sha"]+" digest="+value["digest"]+
              " upgrade_run="+str(value["upgrade_run"])+" mutation_authorized=false")
        return 0
    except Exception:
        print("IDENTITY_STAGING_LIVE_BLOCKED",file=sys.stderr)
        return 1

if __name__=="__main__":sys.exit(main())
