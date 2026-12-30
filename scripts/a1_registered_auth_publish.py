"""Fixed GitHub browser receipt preparation; no provider credentials or payload upload."""
from __future__ import annotations
import datetime as dt
import os
from pathlib import Path
import sys

import a1_registered_auth_evidence as auth
import a1_component_consumer as component
import staging_dispatch as dispatch

OPERATION="a1-registered-auth"


def admitted(env,*,call=dispatch.gh,now=None):
    dispatch.check_context(env,"workflow_dispatch")
    request,issue,infra,encoded=(env.get(k,"") for k in ("REQUEST_ID","DISPATCH_ISSUE","INFRA_SHA","AUTH_CHALLENGE"))
    dispatch.require(dispatch.NUMBER.fullmatch(request) and dispatch.NUMBER.fullmatch(issue)
        and infra==env["GITHUB_SHA"] and env.get("GITHUB_ACTOR")==env.get("GITHUB_TRIGGERING_ACTOR")=="github-actions[bot]")
    row=auth.from_token(encoded)
    auth.require(row["infra_sha"]==infra)
    instant=now or dt.datetime.now(dt.timezone.utc);auth.fresh(row,instant)
    prefix="repos/"+dispatch.REPO
    current=call(prefix+"/issues/"+issue);comment=call(prefix+"/issues/comments/"+request)
    dispatch.require(str(current["number"])==issue and current["state"]=="open" and "pull_request" not in current
        and current["author_association"]=="OWNER" and dispatch.owner(current["user"]))
    dispatch.require(comment["id"]==int(request) and comment["author_association"]=="OWNER"
        and dispatch.owner(comment["user"]) and comment["created_at"]==comment["updated_at"]
        and comment["issue_url"]==f"https://api.github.com/{prefix}/issues/{issue}")
    created=dt.datetime.fromisoformat(comment["created_at"].replace("Z","+00:00"))
    if dispatch.has_train_context(env):
        mode,tx,front,_=dispatch.train_intent(env,comment,infra,call,now=instant)
        dispatch.require(mode=="release" and row["phase"] in ("predecessor-verified","committed"))
        auth.matches(row,tx,row["phase"],infra)
        dispatch.require(row["frontend_sha"]==row["frontend_release"]==front and created<=auth.utc(row["issued_at"])<=instant)
    else:
        dispatch.require(comment["body"]==f"/shadowops staging {OPERATION} {infra} {encoded}"
            and auth.utc(row["issued_at"])<=created<=instant)
    dispatch.require(call(prefix+"/git/ref/heads/main")["object"]["sha"]==infra)
    return row


def operate(mode,env,*,admit=admitted):
    row=admit(env)
    root=Path(env["RUNNER_TEMP"])/"registered-auth"
    if mode=="prepare":
        root.mkdir(mode=0o700)
        component.atomic(root/"challenge.json",component.canonical(row),0o400)
    elif mode=="browser-success":
        auth.require(env.get("GITHUB_JOB")=="verify")
        auth.require((root/"verified").read_bytes()==b"REGISTERED_AUTH_BROWSER_OK\n")
        auth.require(auth.decode((root/"challenge.json").read_bytes())==row)
        auth.require(admit(env)==row)
        with open(env["GITHUB_OUTPUT"],"a",encoding="ascii") as output:
            output.write("verified=true\n")
    elif mode=="receipt":
        # Separate protected signer job has NO browser or account secrets.
        # Its fixed workflow passes this only from the successful verify job.
        auth.require(env.get("GITHUB_JOB")=="sign" and env.get("AUTH_BROWSER_VERIFIED")=="true")
        auth.require(auth.decode((root/"challenge.json").read_bytes())==row)
        component.atomic(root/"receipt.json",auth.receipt(row),0o400)
    elif mode=="recheck":
        auth.require(env.get("GITHUB_JOB")=="sign" and env.get("AUTH_BROWSER_VERIFIED")=="true")
        auth.require((root/"receipt.json").read_bytes()==auth.receipt(row))
    else:raise ValueError()
    auth.require(admit(env)==row)


def main():
    try:
        if len(sys.argv)!=2:raise ValueError()
        operate(sys.argv[1],os.environ)
        print("REGISTERED_AUTH_EVIDENCE_PREPARED")
        return 0
    except Exception:
        print("REGISTERED_AUTH_EVIDENCE_BLOCKED",file=sys.stderr)
        return 1


if __name__=="__main__":raise SystemExit(main())
