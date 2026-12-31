"""Owner-fenced OCI runner for one fixed installed registered staging operator.

No installer, shell parameters, arbitrary URL, host or path. One submission;
ambiguous provider output is never a successful mutation or a retry grant.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

import a1_registered_auth_evidence as auth
import staging_dispatch as dispatch
import oci_control_plane as control
import project_registered_backend_journal as journal

WRAPPER="/usr/local/sbin/shadowops-registered-release"
ROOT_POLICY_WRAPPER="/usr/local/sbin/shadowops-registered-root-policy"
ROOT_POLICY_SOURCE=Path(__file__).resolve().parents[1]/"host/a1-registered-root-policy-control.py"
SOURCE=Path(__file__).resolve().parents[1]/"host/a1-registered-release-control.py"
LANES=("registered-tactics","registered-tactical")
PHASES=("predecessor-verified","committed","rolled-back")
WORD=re.compile(r"[a-zA-Z0-9_-]{1,950}\Z")
SHA=re.compile(r"[a-f0-9]{40}\Z")
HEX=re.compile(r"[a-f0-9]{64}\Z")
TERMINAL={"SUCCEEDED","FAILED","TIMED_OUT","CANCELED","EXPIRED"}
OPERATION="a1-registered-release"
DIRECT_WORKFLOW_REF=dispatch.REPO+"/.github/workflows/"+dispatch.REGISTERED_RELEASE_CONTROL_WORKFLOW+"@refs/heads/main"
TRAIN_WORKFLOW_REF=dispatch.REGISTERED_TRAIN_REF
DESCRIPTORS=Path(__file__).resolve().parents[1]/"config/a1-releases"
# The root-side modules emit only these literal stages on failure.
HOST_STAGES=("budget-admission","request","predecessor","custody","signature","backup",
             "backup-admission","backup-custody","backup-capture","backup-local-archive",
             "backup-archive-readback","backup-isolated-restore","backup-local-proof",
             "backup-remote-custody","backup-final-receipt","authenticated-predecessor",
             "candidate-cache","journal-switch")

# Keep old read-only receipts valid while the owner-reviewed controller rolls
# forward. The new field accepts only a finite literal stage alphabet.
READER_PHASES=frozenset({"unverified","verified","mongo-connect-or-role","mongo-authentication","mongo-role","mongo-scope","mongo-scope-broad","mongo-scope-denial-unverified","mongo-effective-privileges-unverified","mongo-effective-privileges-broad",
    "scope","vault-locator","instance-client","runtime-before-validate","backup-bind","runtime-after-validate","runtime-recheck",
    "runtime-before-read","backup-read","runtime-after-read"} |
    {f"{phase}-http-{status}" for phase in ("runtime-before-read","backup-read","runtime-after-read")
     for status in (400,401,403,404,409,422,429,500,502,503,504)}) | frozenset(f"mongo-denial-{c}-{n}-{s}" for c in ("2","18","26","50","59","73","8000","other","missing")
    for n in ("atlas","unauthorized","other","missing") for s in ("namespace","command","auth-other","other","missing"))



class Blocked(ValueError):pass


def require(ok,reason="registered-control-request-unverified"):
    if not ok:raise Blocked(reason)


def parse(value):
    require(isinstance(value,str) and 1<=len(value)<=1200)
    args=value.split(" ")
    require(len(args)<=5 and all(WORD.fullmatch(a) for a in args) and " ".join(args)==value)
    action=args[0]
    if action=="root-policy":
        require(len(args)>=2)
        if args[1] in ("status","recover"):require(len(args)==3 and HEX.fullmatch(args[2]))
        else:require(args[1]=="apply" and len(args)==5 and SHA.fullmatch(args[2]) and HEX.fullmatch(args[3]) and HEX.fullmatch(args[4]) and args[3]!=args[4])
    elif action=="status":require(len(args)==1)
    else:
        require(len(args)>=2 and args[1] in LANES)
        if action in ("plan","rollback"):require(len(args)==2)
        elif action=="apply":require(len(args)==3 and auth.TOKEN.fullmatch(args[2]))
        elif action=="settle":require(len(args)==3 and args[2] in ("committed","rolled-back"))
        elif action=="challenge":
            require(len(args)==5 and args[2] in PHASES and SHA.fullmatch(args[3]) and
                    ((args[1]=="registered-tactical" and args[4]==args[3])
                     or (args[1]=="registered-tactics" and re.fullmatch(r"[a-f0-9]{16}",args[4]))))
        else:raise Blocked("registered-control-request-unverified")
    return args


def admit(env,*,call=dispatch.gh,now=None):
    dispatch.check_context(env,"workflow_dispatch")
    request,issue,infra,operation=(env.get(k,"") for k in ("REQUEST_ID","DISPATCH_ISSUE","INFRA_SHA","REGISTERED_OPERATION"))
    args=parse(operation)
    require(dispatch.NUMBER.fullmatch(request) and dispatch.NUMBER.fullmatch(issue) and infra==env["GITHUB_SHA"]
        and env.get("GITHUB_ACTOR")==env.get("GITHUB_TRIGGERING_ACTOR")=="github-actions[bot]")
    prefix="repos/"+dispatch.REPO
    current=call(prefix+"/issues/"+issue);comment=call(prefix+"/issues/comments/"+request)
    require(str(current["number"])==issue and current["state"]=="open" and "pull_request" not in current
        and current["author_association"]=="OWNER" and dispatch.owner(current["user"]))
    require(comment["id"]==int(request) and comment["author_association"]=="OWNER" and dispatch.owner(comment["user"])
        and comment["created_at"]==comment["updated_at"] and comment["issue_url"]==f"https://api.github.com/{prefix}/issues/{issue}")
    instant=now or dt.datetime.now(dt.timezone.utc)
    if dispatch.has_train_context(env):
        try:mode,tx,front,_=dispatch.train_intent(env,comment,infra,call,now=instant)
        except Exception:raise Blocked("registered-control-request-unverified") from None
        lane=tx["lane"]
        if args in (["status"],["plan",lane]):
            require(not env.get("TRAIN_AUTH_CHALLENGE"))
        else:
            require(mode=="release")
            if args[0]=="challenge":
                require(args[1:]==[lane,args[2],front,front] and args[2] in PHASES
                        and not env.get("TRAIN_AUTH_CHALLENGE"))
            elif args[0] in ("apply","settle"):
                challenge=auth.from_token(env.get("TRAIN_AUTH_CHALLENGE",""))
                phase="predecessor-verified" if args[0]=="apply" else args[2]
                auth.matches(challenge,tx,phase,infra);auth.fresh(challenge,instant)
                require(challenge["frontend_sha"]==front and challenge["frontend_release"]==front and args[1]==lane)
                if args[0]=="apply":
                    from a1_registered_budget import decode
                    _,budget=decode(args[2])
                    require(budget["schema"]==2 and budget["lane"]==lane and budget["transaction"]==tx["id"]
                            and budget["infra_sha"]==infra and auth.utc(budget["issued_at"])<=instant<auth.utc(budget["expires_at"]))
                else:require(args in (["settle",lane,"committed"],["settle",lane,"rolled-back"]))
            elif args==["rollback",lane]:
                # Admission permits the exact existing one-shot host operation.
                # Root independently proves the exact candidate has definitely
                # failed. Failed browser evidence alone cannot authorize rollback.
                require(not env.get("TRAIN_AUTH_CHALLENGE"))
            else:raise Blocked("registered-control-request-unverified")
    else:
        require(dispatch.REGISTERED_TRAIN_COMMAND.fullmatch(comment["body"]) is None
            and env.get("GITHUB_WORKFLOW_REF")==DIRECT_WORKFLOW_REF
            and comment["body"]==f"/shadowops staging {OPERATION} {infra} {operation}")
    require(dt.timedelta(0)<=instant-journal.moment(comment["created_at"])<=dt.timedelta(hours=1))
    require(call(prefix+"/git/ref/heads/main")["object"]["sha"]==infra,"infra-superseded")
    return request,infra,args


def host_command(args,wrapper_sha):
    require(parse(" ".join(args))==args and HEX.fullmatch(wrapper_sha))
    # Tokens/arguments are ASCII data only. No shell metacharacter can pass
    # parse(), and neither a caller command nor an alternate path is accepted.
    wrapper=ROOT_POLICY_WRAPPER if args[0]=="root-policy" else WRAPPER
    command_args=args[1:] if args[0]=="root-policy" else args
    command=("set -eu\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\nexport PATH\n"
             +f'if ! (test -f {wrapper} && test ! -L {wrapper} && test "$(stat -c %u:%a {wrapper})" = 0:755); then '
             +"printf '%s\\n' 'REGISTERED_CONTROL_HOST_BLOCKED wrapper-absent-or-unsafe'; exit 1; fi\n"
             +f"if ! printf '%s  %s\\n' {wrapper_sha} {wrapper} | sha256sum --check --status; then "
             +"printf '%s\\n' 'REGISTERED_CONTROL_HOST_BLOCKED wrapper-hash-mismatch'; exit 1; fi\n"
             +f"if result=$(sudo --non-interactive {wrapper} {' '.join(command_args)} 2>&1); then\n"
             +"  case \"$result\" in\n  'REGISTERED_RELEASE_CONTROL '*|'REGISTERED_AUTH_CHALLENGE '*|'REGISTERED_ROOT_POLICY '*) printf '%s\\n' \"$result\" ;;\n"
             +"  *) printf '%s\\n' 'REGISTERED_CONTROL_HOST_BLOCKED receipt-unverified'; exit 1 ;;\n  esac\n"
             +"else\n"
             +"  nl='\n'\n  first=${result%%\"$nl\"*}\n  stage=${first#REGISTERED_CONTROL_STAGE }\n"
             +"  case \"$stage\" in "+"|".join(HOST_STAGES)+")\n"
             +"    if [ \"$result\" = \"REGISTERED_CONTROL_STAGE $stage${nl}REGISTERED_RELEASE_CONTROL_BLOCKED inspect-durable-state-before-retry\" ]; then "
             +"printf '%s\\n' \"REGISTERED_CONTROL_HOST_BLOCKED stage=$stage\"; exit 1; fi ;;\n  esac\n"
             +"  printf '%s\\n' 'REGISTERED_CONTROL_HOST_BLOCKED inspect-durable-state-before-retry'; exit 1; fi\n")
    require(len(command.encode("ascii"))<=4096)
    return command


def receipt(state,content,infra,args):
    raw=getattr(content,"text",None)
    if args[0]=="apply" and state=="FAILED" and type(getattr(content,"exit_code",None)) is int and content.exit_code!=0 and isinstance(raw,str) and len(raw)<=1024:
        for stage in HOST_STAGES:
            if raw.strip()=="REGISTERED_CONTROL_HOST_BLOCKED stage="+stage:
                raise Blocked("host-stage-"+stage+"-inspect")
    require(state=="SUCCEEDED" and type(getattr(content,"exit_code",None)) is int and content.exit_code==0
        and isinstance(raw,str) and 0<len(raw.encode())<=1024,"host-outcome-unverified-inspect")
    raw=raw.strip()
    action=args[0]
    if action=="root-policy":
        require(raw.startswith("REGISTERED_ROOT_POLICY "))
        row=json.loads(raw.removeprefix("REGISTERED_ROOT_POLICY "),object_pairs_hook=auth.pkg.unique)
        require(isinstance(row,dict) and set(row)=={"status","installed_manifest_sha256"} and isinstance(row["installed_manifest_sha256"],str) and HEX.fullmatch(row["installed_manifest_sha256"]))
        if args[1]=="apply":require(row["status"]=="committed" and row["installed_manifest_sha256"]==args[4])
        elif args[1]=="recover":require(row["status"]=="rolled-back" and row["installed_manifest_sha256"]!=args[2])
        else:require(row["status"] in ("not-started","candidate-staged","committed","rolled-back","prepared-before-swap","swapped-awaiting-verification"))
        return row
    if action=="challenge":
        require(raw.startswith("REGISTERED_AUTH_CHALLENGE "))
        token=raw.split(" ",1)[1]
        row=auth.from_token(token)
        require(row["infra_sha"]==infra and row["lane"]==args[1] and row["phase"]==args[2]
            and row["frontend_sha"]==args[3] and row["frontend_release"]==args[4])
        return {"action":"challenge","token":token,"mutation_authorized":False}
    require(raw.startswith("REGISTERED_RELEASE_CONTROL "))
    result=raw[len("REGISTERED_RELEASE_CONTROL "):]
    if action=="status":
        row=json.loads(result,object_pairs_hook=auth.pkg.unique)
        require(set(row)=={"status","writes","active","terminal"} and row["status"]=="installed"
            and type(row["writes"]) is int and row["writes"]==0 and set(row["terminal"])==set(LANES)
            and all(value in (None,"committed","rolled-back") for value in row["terminal"].values()))
        active=row["active"]
        require(active is None or (isinstance(active,dict) and set(active)=={"lane","phase"}
            and active["lane"] in LANES and active["phase"] in ("prepared","applying","awaiting-verification","rolling-back")))
        return row
    if action=="plan":
        row=json.loads(result,object_pairs_hook=auth.pkg.unique)
        require(isinstance(row,dict) and row.get("lane")==args[1] and type(row.get("writes")) is int and row["writes"]==0
                and row.get("deployment_authorized") is False)
        phase_value=row.get("phase")
        if phase_value=="predecessor-exact":
            fields={"lane","phase","source_sha","candidate_sha","writes","backup_verified","authenticated_verified","deployment_authorized"}
            require(set(row) in (fields,fields|{"backup_preflight"})
                and all(isinstance(row[k],str) and SHA.fullmatch(row[k]) for k in ("source_sha","candidate_sha"))
                and row["backup_verified"] is False and row["authenticated_verified"] is False)
            if "backup_preflight" in row:
                check=row["backup_preflight"]
                base={"custody","effective_reader","local_checkpoint","restore_image"}
                require(isinstance(check,dict) and set(check) in (base,base|{"reader_phase"})
                        and check["custody"] in ("verified","unverified")
                        and check["effective_reader"] in ("verified","unverified")
                        and check["local_checkpoint"] in ("absent","archive-only","archive-and-proof","unverified")
                        and check["restore_image"] in ("absent","cached","unverified"))
                if "reader_phase" in check:
                    require(check["reader_phase"] in READER_PHASES and
                            (check["reader_phase"]=="verified")== (check["effective_reader"]=="verified"))
        else:
            require(phase_value in ("recover-active-intent-first","already-committed","already-rolled-back")
                and set(row)=={"lane","phase","writes","deployment_authorized"})
        return row
    allowed={"apply":{"awaiting-authenticated-verification","already-committed","already-rolled-back"},
             "rollback":{"awaiting-authenticated-rollback-verification"},
             "settle":{args[2] if len(args)>2 else ""}}
    require(result in allowed[action],"host-operation-receipt-unverified")
    return {"lane":args[1],"action":action,"result":result}


def invoke(sdk,config,request,infra,args,wrapper_sha,*,fence,pause=time.sleep,clock=time.monotonic):
    host=control.verified_run_command_host(sdk,config);compartment,instance=host
    models=sdk.compute_instance_agent.models
    details=models.CreateInstanceAgentCommandDetails(
        compartment_id=compartment,execution_time_out_in_seconds=1200,
        target=models.InstanceAgentCommandTarget(instance_id=instance),
        content=models.InstanceAgentCommandContent(source=models.InstanceAgentCommandSourceViaTextDetails(text=host_command(args,wrapper_sha)),
                                                   output=models.InstanceAgentCommandOutputViaTextDetails(output_type="TEXT")),
        display_name="registered-release-control-"+request)
    client=sdk.compute_instance_agent.ComputeInstanceAgentClient(config,
        retry_strategy=sdk.retry.NoneRetryStrategy())
    fence();require(control.verified_run_command_host(sdk,config)==host,"host-binding-changed")
    # Submit exactly once. A transport error may already have created a root
    # command. No retry; subsequent owner automation may query status only.
    try:
        submitted=client.create_instance_agent_command(create_instance_agent_command_details=details,
            retry_strategy=sdk.retry.NoneRetryStrategy()).data
    except Exception:raise Blocked("host-submit-unverified-inspect") from None
    require(bool(getattr(submitted,"id",None)),"host-submit-unverified-inspect")
    print("REGISTERED_CONTROL_COMMAND_ACCEPTED")
    deadline=clock()+1260
    while clock()<deadline:
        execution=client.get_instance_agent_command_execution(instance_agent_command_id=submitted.id,instance_id=instance).data
        state=str(getattr(execution,"lifecycle_state","")).upper()
        if state in TERMINAL:
            result=receipt(state,getattr(execution,"content",None),infra,args)
            require(control.verified_run_command_host(sdk,config)==host,"host-binding-changed")
            fence()
            return result
        pause(5)
    raise Blocked("host-outcome-unverified-inspect")


def ambiguous_train_apply(error,args,env):
    # A provider may have accepted the only apply command even without a
    # reliable terminal receipt. A release-train stage may *request* journal
    # reconciliation, not claim deployment success. Direct calls still fail.
    if (dispatch.has_train_context(env) and env.get("TRAIN_MODE")=="release"
            and args[:2]==["apply","registered-tactical"] and len(args)==3
            and str(error) in ("host-submit-unverified-inspect","host-outcome-unverified-inspect")):
        return {"lane":"registered-tactical","action":"apply","result":"requires-recovery"}
    raise error


def train_outputs(result,args,env):
    if not dispatch.has_train_context(env):return
    mode=env.get("TRAIN_MODE")
    require(mode in ("inspect","release"))
    phase,outcome,active_lane,ready,token="none","none","none","false",""
    if args[0] in ("status","plan"):
        require(result["writes"]==0 and type(result["writes"]) is int)
        if args[0]=="status":
            active=result["active"]
            phase="idle" if active is None else active["phase"]
            active_lane="none" if active is None else active["lane"]
            require(phase in ("idle","prepared","applying","awaiting-verification","rolling-back")
                    and active_lane in ("none",*LANES))
            outcome=result["terminal"]["registered-tactical"] or "none"
            require(outcome in ("none","committed","rolled-back"))
        else:
            phase=result["phase"]
            require(phase in ("predecessor-exact","recover-active-intent-first","already-committed","already-rolled-back")
                    and result["deployment_authorized"] is False)
            check=result.get("backup_preflight",{})
            if phase=="predecessor-exact" and check.get("custody")==check.get("effective_reader")=="verified" \
                    and check.get("reader_phase")=="verified" and check.get("local_checkpoint")=="absent":
                ready="true"
    else:
        require(mode=="release" and args[0] in ("challenge","apply","rollback","settle") and args[1]=="registered-tactical")
        if args[0]=="challenge":
            token=result["token"];row=auth.from_token(token)
            require(row["transaction"]==env["TRAIN_TRANSACTION"] and row["frontend_sha"]==env["TRAIN_FRONTEND_SHA"])
        elif args[0]=="apply":
            outcome=result["result"];require(outcome in ("awaiting-authenticated-verification","already-committed","already-rolled-back","requires-recovery"))
        elif args[0]=="rollback":
            outcome=result["result"];require(outcome=="awaiting-authenticated-rollback-verification")
        else:
            outcome=result["result"];require(outcome==args[2] and outcome in ("committed","rolled-back"))
    with open(env["GITHUB_OUTPUT"],"a",encoding="ascii") as output:
        output.write(f"phase={phase}\noutcome={outcome}\nactive_lane={active_lane}\nready={ready}\ntoken={token}\nwrites={'0' if args[0] in ('status','plan') else 'unreported'}\n")


def main():
    try:
        import oci
        env=os.environ
        expected=admit(env)
        request,infra,args=expected
        def fence():require(admit(env)==expected,"infra-superseded")
        config=control.config_from_env(oci,env)
        require(config["region"]=="eu-frankfurt-1")
        wrapper_sha=hashlib.sha256((ROOT_POLICY_SOURCE if args[0]=="root-policy" else SOURCE).read_bytes()).hexdigest()
        try:
            result=invoke(oci,config,request,infra,args,wrapper_sha,fence=fence)
        except Blocked as error:
            result=ambiguous_train_apply(error,args,env)
            train_outputs(result,args,env)
            print("REGISTERED_TRAIN_RECONCILIATION_REQUIRED reason="+str(error)+" mutation_verified=false")
            return 0
        train_outputs(result,args,env)
        # Reconstruct a finite public literal projection. No provider data
        # or credentials can enter output; challenge is intentionally public.
        action=args[0]
        if action=="challenge":
            print("REGISTERED_AUTH_CHALLENGE "+result["token"])
        elif action=="status":
            print("REGISTERED_RELEASE_CONTROL_RECEIPT "+json.dumps(result,sort_keys=True))
        elif action=="plan":
            print("REGISTERED_RELEASE_CONTROL_RECEIPT "+json.dumps(result,sort_keys=True))
        else:
            print("REGISTERED_RELEASE_CONTROL_RECEIPT "+json.dumps(result,sort_keys=True))
        return 0
    except Blocked as error:
        allowed={"registered-control-request-unverified","infra-superseded","host-binding-changed",
                 "host-submit-unverified-inspect","host-outcome-unverified-inspect","host-operation-receipt-unverified"}
        allowed.update("host-stage-"+stage+"-inspect" for stage in HOST_STAGES)
        print("REGISTERED_CONTROL_BLOCKED reason="+next((v for v in allowed if v==str(error)),"unverified-inspect"),file=sys.stderr)
        return 1
    except Exception:
        print("REGISTERED_CONTROL_BLOCKED reason=unverified-inspect",file=sys.stderr)
        return 1


if __name__=="__main__":raise SystemExit(main())
