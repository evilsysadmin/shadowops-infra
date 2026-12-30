"""Reviewed candidate: read-only provider evidence and isolated signed v2 receipt.

No complete realtime usage claim, data upload, billing update or host mutation.
Do not activate until the owner-approved root maintenance transition.
"""
import base64
import datetime as dt
import os
from pathlib import Path
import sys

import a1_component_consumer as component
import a1_registered_auth_evidence as auth
import a1_registered_budget as budget
import a1_registered_storage_probe as inventory
import oci_control_plane as control
import staging_dispatch as dispatch

OPERATION="a1-registered-backup-budget"

def admitted(env,*,call=dispatch.gh,now=None):
    dispatch.check_context(env,"workflow_dispatch")
    request,issue,infra,lane,tx=(env.get(k,"") for k in ("REQUEST_ID","DISPATCH_ISSUE","INFRA_SHA","LANE","TRANSACTION"))
    dispatch.require(dispatch.NUMBER.fullmatch(request) and dispatch.NUMBER.fullmatch(issue) and
        infra==env["GITHUB_SHA"] and dispatch.SHA.fullmatch(infra) and lane in budget.adapter.LANES and
        auth.HEX.fullmatch(tx) and env.get("GITHUB_ACTOR")==env.get("GITHUB_TRIGGERING_ACTOR")=="github-actions[bot]")
    instant=now or dt.datetime.now(dt.timezone.utc)
    prefix="repos/"+dispatch.REPO
    current=call(prefix+"/issues/"+issue);comment=call(prefix+"/issues/comments/"+request)
    dispatch.require(str(current["number"])==issue and current["state"]=="open" and "pull_request" not in current
                    and current["author_association"]=="OWNER" and dispatch.owner(current["user"]))
    dispatch.require(comment["id"]==int(request) and comment["author_association"]=="OWNER"
        and dispatch.owner(comment["user"]) and comment["created_at"]==comment["updated_at"]
        and comment["issue_url"]==f"https://api.github.com/{prefix}/issues/{issue}")
    created=dt.datetime.fromisoformat(comment["created_at"].replace("Z","+00:00"))
    if dispatch.has_train_context(env):
        mode,transaction,_,_=dispatch.train_intent(env,comment,infra,call,now=instant)
        dispatch.require(mode=="release" and transaction["lane"]==lane and transaction["id"]==tx)
    else:
        dispatch.require(comment["body"]==f"/shadowops staging {OPERATION} {infra} {lane} {tx}"
            and dt.timedelta(0)<=instant-created<=dt.timedelta(minutes=20))
    dispatch.require(call(prefix+"/git/ref/heads/main")["object"]["sha"]==infra)
    return infra,lane,tx


def encode(row):
    raw=component.canonical(budget.checked(row))
    token=base64.urlsafe_b64encode(raw).decode().rstrip("=")
    budget.decode(token)
    return token


def provider_receipt(env,sdk,*,admit=admitted,observe=inventory.observe,
                     clock=lambda:dt.datetime.now(dt.timezone.utc)):
    first=admit(env)
    before=clock()
    config=control.config_from_env(sdk,env)
    v=observe(sdk,config)
    after=clock().replace(microsecond=0)
    # This is a finite reported bound over closed days, not actual complete
    # current-month requests. The explicit current no-upgrade Free Tier
    # plan is the economic guard; unknown/paid/upgrade never signs.
    dispatch.require(before.date()==after.date() and before<=after+dt.timedelta(seconds=1)
        and v["subscription_plan"]=="free-tier-no-upgrade" and v["home_region_verified"] is True
        and v["aggregate_approximate_storage"]=="under-1GiB"
        and v["reported_request_meter"]=="reported-under-25k" and v["iam_scope"]=="exact-no-broad-runtime-grant"
        and v["bucket_shape"] in ("empty-exact","occupied-one-exact","occupied-multiple-exact")
        and v["bucket"]=={"present":True,"policy_exact":True,"below_dedicated_cap":True})
    dispatch.require(admit(env)==first)
    infra,lane,tx=first
    return budget.checked({
        "schema":2,"environment":"staging","lane":lane,"transaction":tx,"infra_sha":infra,
        "bucket":budget.BUCKET,"issued_at":auth.iso(after),"expires_at":auth.iso(after+budget.TTL),
        "month":after.strftime("%Y-%m"),"storage_bound":"under-1GiB","reported_request_bound":25000,
        "max_new_bytes":budget.MAX_OBJECT,"max_bucket_bytes":budget.MAX_BUCKET,"owner_scope_verified":True,
        "free_tier_no_upgrade":True,"reported_window_end":auth.iso(after.replace(hour=0,minute=0,second=0))})


def signer_receipt(env,*,admit=admitted,clock=lambda:dt.datetime.now(dt.timezone.utc)):
    first=admit(env)
    dispatch.require(env.get("GITHUB_JOB")=="sign" and env.get("BUDGET_PROVIDER_VERIFIED")=="true")
    raw,row=budget.decode(env["BUDGET_EVIDENCE_TOKEN"])
    dispatch.require(row["schema"]==2 and (row["infra_sha"],row["lane"],row["transaction"])==first
                     and auth.utc(row["issued_at"])<=clock()<auth.utc(row["expires_at"]))
    dispatch.require(admit(env)==first)
    return raw


def main():
    try:
        mode=sys.argv[1]
        if len(sys.argv)!=2:raise ValueError()
        env=os.environ
        if mode=="observe":
            import oci
            row=provider_receipt(env,oci)
            with open(env["GITHUB_OUTPUT"],"a",encoding="ascii") as output:
                output.write("verified=true\ntoken="+encode(row)+"\n")
            print("REGISTERED_BACKUP_BUDGET_FREE_TIER_OBSERVED complete_current_month_usage=false")
        elif mode=="sign":
            raw=signer_receipt(env)
            root=Path(env["RUNNER_TEMP"])/"registered-budget"
            root.mkdir(mode=0o700)
            component.atomic(root/"receipt.json",raw,0o400)
        elif mode=="recheck":
            raw=signer_receipt(env)
            dispatch.require((Path(env["RUNNER_TEMP"])/"registered-budget"/"receipt.json").read_bytes()==raw)
            # Canonical, expiring, transaction-specific public metadata only;
            # not a credential and no actual storage data or provider IDs.
            print("REGISTERED_BACKUP_FREE_TIER_BUDGET_ATTESTED token="+env["BUDGET_EVIDENCE_TOKEN"])
        else:raise ValueError()
        return 0
    except Exception:
        print("REGISTERED_BACKUP_BUDGET_BLOCKED",file=sys.stderr)
        return 1

if __name__=="__main__":raise SystemExit(main())
