#!/usr/bin/env python3
"""Read-only admission of a successful main Portal CI run.

No deployment, cloud credential, artifact download or workflow dispatch.
The event is only a hint: GitHub's exact run, attempt and required job
receipts must agree before the existing portal source fence is evaluated.
"""
import json
import os
from pathlib import Path
import sys

import portal_main_admission as admission

WORKFLOW_ID = 392195952
WORKFLOW_PATH = ".github/workflows/shadowops-portal-ci.yml"
JOBS = {"portal", "Visual QA / 3D and fallback screenshots"}


class SignalBlocked(ValueError):
    pass


def repository(value):
    return value.get("full_name") if isinstance(value,dict) else None


def source(run):
    if not isinstance(run,dict):
        raise SignalBlocked("run-envelope")
    sha=run.get("head_sha")
    if (run.get("workflow_id")!=WORKFLOW_ID or run.get("path")!=WORKFLOW_PATH
            or run.get("event")!="push" or run.get("head_branch")!="main"
            or repository(run.get("head_repository"))!=admission.REPO
            or repository(run.get("repository"))!=admission.REPO
            or run.get("status")!="completed" or run.get("conclusion")!="success"
            or not isinstance(sha,str) or not admission.SHA.fullmatch(sha)):
        raise SignalBlocked("run-provenance")
    run_id,attempt=run.get("id"),run.get("run_attempt")
    if type(run_id) is not int or run_id<=0 or type(attempt) is not int or attempt<=0:
        raise SignalBlocked("run-identity")
    return run_id,attempt,sha


def inspect(event, *, api=admission.api):
    if (not isinstance(event,dict) or event.get("action")!="completed"
            or repository(event.get("repository"))!=admission.REPO):
        raise SignalBlocked("event-envelope")
    run_id,attempt,sha=source(event.get("workflow_run"))
    prefix="repos/"+admission.REPO+"/actions/runs/"+str(run_id)
    if source(api(prefix))!=(run_id,attempt,sha):
        raise SignalBlocked("run-changed")
    result=api(prefix+"/attempts/"+str(attempt)+"/jobs?per_page=100")
    if not isinstance(result,dict):
        raise SignalBlocked("jobs-envelope")
    jobs=result.get("jobs")
    count=result.get("total_count")
    if (not isinstance(jobs,list) or type(count) is not int or count!=len(jobs)
            or not 1<=count<100):
        raise SignalBlocked("jobs-incomplete")
    seen=set()
    for job in jobs:
        if not isinstance(job,dict):
            raise SignalBlocked("job-envelope")
        name=job.get("name")
        if not isinstance(name,str):
            raise SignalBlocked("job-envelope")
        if name not in JOBS:
            continue
        if (name in seen or job.get("run_id")!=run_id or job.get("run_attempt")!=attempt
                or job.get("head_sha")!=sha or job.get("status")!="completed"
                or job.get("conclusion")!="success"):
            raise SignalBlocked("required-job")
        seen.add(name)
    if seen!=JOBS:
        raise SignalBlocked("required-job-missing")
    current=api("repos/"+admission.REPO+"/commits/main").get("sha","")
    comparison=None if current==sha else api("repos/"+admission.REPO+"/compare/"+sha+"..."+current)
    try:
        mode=admission.check(sha,current,comparison)
    except ValueError:
        raise SignalBlocked("source-superseded") from None
    return {"source_sha":sha,"ci_run":run_id,"ci_attempt":attempt,"source_fence":mode,
            "required_jobs":len(seen),"publication_authorized":False,"writes":0}


def main():
    try:
        if (os.environ.get("GITHUB_REPOSITORY")!=admission.REPO
                or os.environ.get("GITHUB_EVENT_NAME")!="workflow_run"
                or os.environ.get("GITHUB_REF")!="refs/heads/main"):
            raise SignalBlocked("execution-context")
        event=json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
        result=inspect(event)
        if os.environ.get("GITHUB_OUTPUT"):
            with Path(os.environ["GITHUB_OUTPUT"]).open("a") as out:
                out.write("source_sha="+result["source_sha"]+"\n")
        print("PORTAL_AUTO_ADMISSION_OBSERVED "+json.dumps(result,sort_keys=True))
        return 0
    except Exception as exc:
        # Never log raw event fields, URLs or response bodies.
        label=str(exc) if isinstance(exc,SignalBlocked) else "unclassified"
        print("PORTAL_AUTO_ADMISSION_BLOCKED reason="+label,file=sys.stderr)
        return 1


if __name__=="__main__":
    sys.exit(main())
