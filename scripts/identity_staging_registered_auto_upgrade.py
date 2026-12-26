#!/usr/bin/env python3
"""Exact owner-dispatched staged image upgrade to the adopted A1 only."""
import datetime as dt
import os
import re
import sys
import time

import staging_dispatch as dispatch
from oci_control_plane import config_from_env, verified_run_command_host, DEFAULT_REGION

WRAPPER = "/usr/local/sbin/shadowops-identity-registered-upgrade"
CONFIRM = "UPGRADE_REGISTERED_STAGING_IMAGE"
TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "CANCELED"}

class Blocked(ValueError):
    pass

def require(condition):
    if not condition:
        raise Blocked("admission-blocked")

def pair_valid(pair):
    old_sha, old_digest, new_sha, new_digest = pair
    require(dispatch.SHA.fullmatch(old_sha) and dispatch.SHA.fullmatch(new_sha)
            and dispatch.DIGEST.fullmatch(old_digest) and dispatch.DIGEST.fullmatch(new_digest)
            and old_sha != new_sha and old_digest != new_digest)

def admitted(env, *, now=None, call=dispatch.gh, observe=dispatch.identity_release):
    dispatch.check_context(env, "workflow_dispatch")
    request, issue, infra = (env.get(key, "") for key in ("REQUEST_ID","DISPATCH_ISSUE","INFRA_SHA"))
    pair = tuple(env.get(key, "") for key in ("OLD_SHA","OLD_DIGEST","NEW_SHA","NEW_DIGEST"))
    pair_valid(pair)
    require(dispatch.NUMBER.fullmatch(request) and dispatch.NUMBER.fullmatch(issue))
    require(infra == env["GITHUB_SHA"] and env.get("CONFIRM") == CONFIRM)
    require(env.get("GITHUB_ACTOR") == "github-actions[bot]"
            and env.get("GITHUB_TRIGGERING_ACTOR") == "github-actions[bot]")
    # Defense in depth: the child independently binds the command to the
    # configured owner control issue, original unedited exact comment and actor.
    prefix = f"repos/{dispatch.REPO}"
    current = call(f"{prefix}/issues/{issue}")
    comment = call(f"{prefix}/issues/comments/{request}")
    require(current["state"] == "open" and "pull_request" not in current
            and str(current["number"]) == issue and dispatch.owner(current["user"])
            and current["author_association"] == "OWNER")
    require(comment["id"] == int(request) and dispatch.owner(comment["user"])
            and comment["author_association"] == "OWNER"
            and comment["issue_url"] == f"https://api.github.com/{prefix}/issues/{issue}"
            and comment["created_at"] == comment["updated_at"])
    require(comment["body"] == "/shadowops staging identity-upgrade " + infra + " " + " ".join(pair))
    created = dt.datetime.fromisoformat(comment["created_at"].replace("Z","+00:00"))
    require(dt.timedelta(0) <= (now or dt.datetime.now(dt.timezone.utc)) - created <= dt.timedelta(hours=2))
    # Do not retry if already current or an unexpected predecessor is live.
    require(observe() == {"service":"shadowops-identity","environment":"staging","source_sha":pair[0]})
    return request, infra, pair

def command(pair):
    pair_valid(pair)
    return "set -eu\ntest -x " + WRAPPER + "\nsudo --non-interactive " + WRAPPER + " upgrade " + " ".join(pair) + "\n"

def exact_receipt(state, content, pair):
    expected = "REGISTERED_AUTO_UPGRADE_OK old_sha=" + pair[0] + " source_sha=" + pair[2] + " digest=" + pair[3]
    text = str(getattr(content,"text","") or "").strip()
    if state == "SUCCEEDED" and getattr(content,"exit_code",None) == 0 and text == expected:
        return expected
    allowed = {"candidate-failed-rollback-verified","rollback-unverified-stop","active-release-changed",
               "lock-busy","image-attestation-failed","reader-compatibility-unverified",
               "restore-evidence-invalid","pending-transition","identity-unhealthy","vault-custody",
               "source-or-reader-compatibility-blocked","reader-checkout-changed","active-mount-unverified"}
    prefix = "REGISTERED_AUTO_UPGRADE_BLOCKED reason="
    for line in text.splitlines():
        if line.startswith(prefix) and line[len(prefix):] in allowed:
            raise Blocked(line[len(prefix):])
    raise Blocked("oci-receipt-unverified")

def run_once(sdk, config, request, pair, *, pause=time.sleep, clock=time.monotonic):
    script = command(pair)
    require(dispatch.NUMBER.fullmatch(request) and config["region"] == DEFAULT_REGION)
    compartment, instance = verified_run_command_host(sdk, config)
    models = sdk.compute_instance_agent.models
    details = models.CreateInstanceAgentCommandDetails(
        compartment_id=compartment, execution_time_out_in_seconds=1500,
        target=models.InstanceAgentCommandTarget(instance_id=instance),
        content=models.InstanceAgentCommandContent(
            source=models.InstanceAgentCommandSourceViaTextDetails(text=script),
            output=models.InstanceAgentCommandOutputViaTextDetails(output_type="TEXT")),
        display_name="identity-staging-registered-upgrade-" + request)
    client = sdk.compute_instance_agent.ComputeInstanceAgentClient(config)
    # POST exactly once. An ambiguous timeout is never a reason to submit again.
    created = client.create_instance_agent_command(create_instance_agent_command_details=details,
                                                        retry_strategy=sdk.retry.NoneRetryStrategy()).data
    require(bool(getattr(created,"id",None)))
    deadline = clock()+1620
    while clock() < deadline:
        execution = client.get_instance_agent_command_execution(instance_agent_command_id=created.id,instance_id=instance).data
        state = str(getattr(execution,"lifecycle_state","")).upper()
        if state in TERMINAL:
            return exact_receipt(state,getattr(execution,"content",None),pair)
        pause(5)
    raise Blocked("oci-command-timeout-inspect-before-retry")

def operate(env, *, admit=admitted, run=run_once, observe=dispatch.identity_release, sdk=None):
    request, infra, pair=admit(env)
    if sdk is None:
        import oci as sdk
    config=config_from_env(sdk,env)
    receipt=run(sdk,config,request,pair)
    require(receipt == "REGISTERED_AUTO_UPGRADE_OK old_sha="+pair[0]+" source_sha="+pair[2]+" digest="+pair[3])
    require(observe() == {"service":"shadowops-identity","environment":"staging","source_sha":pair[2]})
    return ("STAGING_DISPATCH_IDENTITY_UPGRADED request_id="+request+" infra_sha="+infra
            +" source_sha="+pair[2]+" digest="+pair[3])

def main():
    try:
        # Owner comment is verified before OCI setup or command creation.
        print(operate(os.environ)); return 0
    except Blocked as exc:
        print("REGISTERED_UPGRADE_WORKFLOW_BLOCKED reason="+str(exc),file=sys.stderr)
    except Exception:
        print("REGISTERED_UPGRADE_WORKFLOW_BLOCKED reason=admission-or-transport-unverified",file=sys.stderr)
    return 1

if __name__=="__main__":
    raise SystemExit(main())
