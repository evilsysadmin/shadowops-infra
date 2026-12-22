#!/usr/bin/env python3
"""Explicit first cutover of the single staging portal, with deny-only rollback."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import portal_cutover_binding as binding
import portal_cutover_policy as policy
import portal_cutover_preflight as preflight
import portal_holding_release as holding
import portal_identity_ready as identity
import portal_main_admission as admission
import portal_pages as portal
import portal_protected_release as sealed
import portal_staging_receipt as receipt
from portal_test_session import Session
import project_pages_inventory as pages

CONFIRM = "PROTECT_PORTAL_STAGING_NOW"
RESUME = "RESUME_PORTAL_STAGING_FROM_HOLDING"
RESUME_BOUND = "RESUME_PORTAL_STAGING_BOUND_HOLDING"
SHA = re.compile(r"[a-f0-9]{40}\Z")


class CutoverBlocked(ValueError):
    pass


def require_synthetic_account(env):
    # This is an explicitly dedicated staging test identity. Refuse personal
    # credentials and fail before any upload, holding or provider write.
    username=env.get("PORTAL_TEST_USERNAME","")
    password=env.get("PORTAL_TEST_PASSWORD","")
    if username!="portal_e2e" or not 15<=len(password)<=1024:
        raise CutoverBlocked("Explicit dedicated portal test account required")


def require_context(env):
    source = env.get("GITHUB_SHA","")
    issuer = env.get("PORTAL_IDENTITY_SHA","")
    if (env.get("GITHUB_REPOSITORY") != admission.REPO
            or env.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or env.get("GITHUB_REF") != "refs/heads/main"
            or env.get("GITHUB_RUN_ATTEMPT") != "1"
            or env.get("PORTAL_CUTOVER_CONFIRM") not in (CONFIRM,RESUME,RESUME_BOUND)
            or not SHA.fullmatch(source) or env.get("REVIEWED_INFRA_SHA") != source
            or not SHA.fullmatch(issuer)
            or env.get("OCI_REGION") != "eu-frankfurt-1"):
        raise CutoverBlocked("Explicit reviewed first staging cutover required")
    read = env.get("CLOUDFLARE_INVENTORY_READ_TOKEN","")
    write = env.get("CLOUDFLARE_API_TOKEN","")
    if not read or not write or read == write:
        raise CutoverBlocked("Independent existing Pages credentials required")
    require_synthetic_account(env)
    if env.get("PORTAL_CUTOVER_CONFIRM") in (RESUME,RESUME_BOUND):
        held=env.get("PORTAL_HOLDING_SHA","")
        if not SHA.fullmatch(held) or held==source:
            raise CutoverBlocked("Exact existing holding source required")
        return source, issuer, (policy.review_from_parts(env)
                                if env.get("PORTAL_CUTOVER_CONFIRM")==RESUME_BOUND else None)
    if env.get("PORTAL_HOLDING_SHA"):
        raise CutoverBlocked("Unexpected holding source for first cutover")
    return source, issuer, policy.review_from_parts(env)


def fence(source):
    if admission.api("repos/"+admission.REPO+"/commits/main").get("sha") != source:
        raise CutoverBlocked("Reviewed Infra source superseded")


def upload(directory, sha, message, *, env):
    # No OCI/session/test secrets inherit into the pinned deployment CLI.
    allowed = ("PATH","HOME","TMPDIR","CLOUDFLARE_ACCOUNT_ID","CLOUDFLARE_API_TOKEN")
    cli_env = {key:env[key] for key in allowed if key in env}
    cli_env.update({"CI":"true","WRANGLER_SEND_METRICS":"false"})
    command = ["npx","--yes","wrangler@4.127.1","pages","deploy",str(directory),
               "--project-name",portal.PROJECT,"--branch","main","--commit-hash",sha,
               "--commit-dirty=false","--commit-message",message]
    try:
        # Never echo Wrangler output; may include opaque deployment aliases.
        result = subprocess.run(command, env=cli_env, capture_output=True, timeout=180, check=False)
    except (OSError,subprocess.SubprocessError):
        raise CutoverBlocked("Pages upload outcome uncertain; inspect before retry") from None
    if result.returncode:
        raise CutoverBlocked("Pages upload outcome uncertain; inspect before retry")


def snapshot(reader):
    item = preflight.owned_snapshot(reader)
    observed, _, drift, bound = preflight.policy(item)
    if drift:
        raise CutoverBlocked("Portal failure policy differs")
    deployment = item["canonical_deployment"]
    return (pages.canonical_identity(deployment),
            deployment["deployment_trigger"]["metadata"].get("commit_message"), bound, observed)


def await_canonical(reader, sha, message, predecessor, *, sleep=time.sleep):
    # Read-only eventual-consistency window; never re-upload on a slow receipt.
    for attempt in range(12):
        pair, seen, bound, settings = snapshot(reader)
        if pair[0] == sha and seen == message and pair != predecessor:
            return pair, bound, settings
        if pair != predecessor:
            raise CutoverBlocked("Unexpected canonical deployment; stop before mutation")
        if attempt != 11:
            sleep(5)
    raise CutoverBlocked("New canonical deployment not verified")


def safe_rollback(reader, writer, *, directory, sha, held, forward_message,
                  holding_observe=holding.observe, sleep=time.sleep, holding_sha=None):
    holding_sha=holding_sha or sha
    pair, message, _, _ = snapshot(reader)
    target = pages.canonical_deployment_id(held["deployment_id"])
    if pair[1] != target:
        # A concurrent foreign publish is not authority to change it.
        if pair[0] != sha or message != forward_message:
            raise CutoverBlocked("Unexpected canonical deployment; manual review required")
        path = "/accounts/"+writer.account+"/pages/projects/"+portal.PROJECT+"/deployments/"+target+"/rollback"
        # A failed/ambiguous acknowledgement may still have committed.
        # Never retry the POST, independently observe canonical + guest denial.
        try:
            status, result = writer.request("POST", path)
            if status != 200 or not isinstance(result, dict) or result.get("id") != target:
                print("PORTAL_ROLLBACK_ACK_UNVERIFIED",flush=True)
        except Exception:
            print("PORTAL_ROLLBACK_ACK_UNVERIFIED",flush=True)
    # Rollback acknowledgement is not proof; allow bounded read-only
    # propagation, refuse a foreign canonical deployment during verification.
    for attempt in range(12):
        try:
            current, current_message, _, _ = snapshot(reader)
        except Exception:
            if attempt==11:
                raise CutoverBlocked("Deny-only rollback outcome unverified") from None
            sleep(5)
            continue
        if current == (holding_sha,target):
            # Canonical metadata can converge before all edge routes stop
            # serving the now-reverted protected candidate. Repeat ONLY the
            # read-only holding observation, never replay the rollback POST.
            try:
                verified = holding_observe(directory, holding_sha, reader)
            except Exception:
                print("PORTAL_ROLLBACK_CONVERGENCE_WAIT",flush=True)
                if attempt==11:
                    raise CutoverBlocked("Deny-only rollback outcome unverified") from None
                sleep(5)
                continue
            if verified != held:
                raise CutoverBlocked("Deny-only rollback outcome unverified")
            return True
        if current != pair or current_message != forward_message:
            raise CutoverBlocked("Unexpected canonical deployment; manual review required")
        if attempt != 11:
            sleep(5)
    raise CutoverBlocked("Deny-only rollback outcome unverified")


def execute(reader, writer, *, env, candidate, directory, source, issuer, reviewed,
            read_custody, session, source_fence=fence, identity_ready=identity.ready,
            upload_page=upload, wait_page=await_canonical,
            holding_observe=holding.observe, binding_apply=binding.bind_holding,
            guest=receipt.guest, signed_in=receipt.signed_in, rollback=safe_rollback,
            holding_sha=None, resume_bound=False):
    if reader.account != writer.account:
        raise CutoverBlocked("Pages credential scope differs")
    resume=holding_sha is not None
    if resume_bound and not resume:
        raise CutoverBlocked("Bound resume requires exact holding")
    if resume and (not SHA.fullmatch(holding_sha) or holding_sha==source
                   or (resume_bound and not isinstance(reviewed,str))
                   or (not resume_bound and reviewed is not None)):
        raise CutoverBlocked("Exact existing holding source required")
    holding_sha=holding_sha or source
    source_fence(source)
    print("PORTAL_CUTOVER_PHASE candidate-admission",flush=True)
    manifest = sealed.verify(candidate,source)
    manifest_digest=hashlib.sha256((candidate/"release.json").read_bytes()).hexdigest()
    forward_message="PORTAL_PROTECTED sha256:"+manifest_digest
    initial=preflight.owned_snapshot(reader)
    plan=preflight.plan_snapshot(initial)
    expected_binding="configured-unverified" if resume_bound else "absent"
    if (plan["policy_drift"] or plan["binding"]!=expected_binding
            or ((not resume or resume_bound) and not hmac.compare_digest(plan["review_digest"],reviewed))):
        raise CutoverBlocked("Reviewed portal predecessor or binding changed")
    old_pair=pages.canonical_identity(initial["canonical_deployment"])
    if resume and old_pair[0]!=holding_sha:
        raise CutoverBlocked("Exact existing holding source required")
    # Both Identity proof and existing synthetic account must work before
    # taking the public portal offline. The token is not emitted or persisted.
    print("PORTAL_CUTOVER_PHASE live-identity-and-custody",flush=True)
    identity_ready(issuer)
    early_proof=binding._proof(read_custody)
    held=None
    session_open=False
    completed=None
    try:
        print("PORTAL_CUTOVER_PHASE synthetic-login",flush=True)
        session.login(env["PORTAL_TEST_USERNAME"],env["PORTAL_TEST_PASSWORD"])
        session_open=True
        package=holding.prepare(directory,holding_sha)
        source_fence(source)
        if resume:
            print("PORTAL_CUTOVER_PHASE resume-existing-holding",flush=True)
            fresh=preflight.owned_snapshot(reader)
            pair, held_policy=holding.canonical_holding(fresh,package)
            if (pair!=old_pair or held_policy["bound"]!=resume_bound
                    or (resume_bound and preflight.plan_snapshot(fresh)["review_digest"]!=reviewed)):
                raise CutoverBlocked("Existing holding identity or binding changed")
        else:
            if preflight.plan_snapshot(preflight.owned_snapshot(reader))["review_digest"]!=reviewed:
                raise CutoverBlocked("Portal predecessor changed before holding")
            print("PORTAL_CUTOVER_PHASE holding-upload",flush=True)
            upload_page(directory,source,package["commit_message"],env=env)
            wait_page(reader,source,package["commit_message"],old_pair)
        print("PORTAL_CUTOVER_PHASE holding-evidence",flush=True)
        held=holding_observe(directory,holding_sha,reader)
        if (held["manifest_sha256"]!=package["manifest_sha256"]
                or held["source_sha"]!=holding_sha or held["mode"]!="deny-only"):
            raise CutoverBlocked("Live deny-only predecessor not verified")
        print("PORTAL_CUTOVER_HOLDING_VERIFIED",flush=True)
        try:
            if not hmac.compare_digest(early_proof,binding._proof(read_custody)):
                raise CutoverBlocked("Portal custody changed before binding")
            if resume_bound:
                print("PORTAL_CUTOVER_PHASE existing-binding-no-write",flush=True)
                confirmed=preflight.owned_snapshot(reader)
                bound_pair,bound_policy=holding.canonical_holding(confirmed,package)
                if bound_pair!=(holding_sha,held["deployment_id"]) or bound_policy["bound"] is not True:
                    raise CutoverBlocked("Existing portal binding or holding changed")
            else:
                print("PORTAL_CUTOVER_PHASE binding",flush=True)
                binding_apply(reader,writer,directory=directory,sha=holding_sha,identity_sha=issuer,
                              expected_holding=held,read_custody=read_custody,
                              fence=lambda:source_fence(source))
            source_fence(source)
            identity_ready(issuer)
            if holding_observe(directory,holding_sha,reader)!=held:
                raise CutoverBlocked("Holding changed before protected publication")
            sealed.verify(candidate,source)
            if hashlib.sha256((candidate/"release.json").read_bytes()).hexdigest()!=manifest_digest:
                raise CutoverBlocked("Sealed candidate changed")
            print("PORTAL_CUTOVER_PHASE protected-upload",flush=True)
            upload_page(candidate,source,forward_message,env=env)
            forward_pair,bound,forward_policy=wait_page(reader,source,forward_message,(holding_sha,held["deployment_id"]))
            if not bound:
                raise CutoverBlocked("Portal binding unavailable after publication")
            print("PORTAL_CUTOVER_PHASE protected-guest-receipt",flush=True)
            guest_checks=guest(manifest)
            print("PORTAL_CUTOVER_PHASE protected-authenticated-receipt",flush=True)
            token,subject=session.issue()
            try:
                auth_checks=signed_in(manifest,candidate,token,subject)
            except receipt.AuthReceiptTransient:
                # A short-lived denial/transport failure can be re-observed,
                # never a byte mismatch or cache defect. No deployment retry.
                print("PORTAL_AUTH_ASSET_CONVERGENCE_RECHECK",flush=True)
                source_fence(source)
                if snapshot(reader)!=(forward_pair,forward_message,True,forward_policy):
                    raise CutoverBlocked("Portal canonical changed during receipt")
                guest_checks=guest(manifest)
                fresh_token,fresh_subject=session.issue()
                if fresh_subject!=subject:
                    raise CutoverBlocked("Synthetic subject changed")
                auth_checks=signed_in(manifest,candidate,fresh_token,fresh_subject)
            if snapshot(reader)!=(forward_pair,forward_message,True,forward_policy):
                raise CutoverBlocked("Portal canonical changed during receipt")
            source_fence(source)
        except Exception as exc:
            print("PORTAL_PROTECTED_FORWARD_FAILED type="+type(exc).__name__,flush=True)
            try:
                rollback(reader,writer,directory=directory,sha=source,held=held,
                         forward_message=forward_message,holding_sha=holding_sha)
            except Exception:
                raise CutoverBlocked("Protected cutover failed; deny-only rollback unverified") from None
            raise CutoverBlocked("Protected cutover failed; deny-only rollback verified") from None
        completed={"sha":source,"manifest_sha256":manifest_digest,"guest_checks":guest_checks,
                "authenticated_checks":auth_checks,"identity_source_sha":issuer,
                "historical_aliases":"not-verified","synthetic_logout":"pending"}
        return completed
    finally:
        # A failed logout must be surfaced, not silently report a revoked
        # session. It must not publish the former unauthenticated catalog.
        if session_open or getattr(session,"_handle",None) is not None:
            try:
                session.logout()
                if completed is not None:
                    completed["synthetic_logout"]="verified"
            except Exception:
                if completed is not None:
                    completed["synthetic_logout"]="not-verified"
                print("PORTAL_SYNTHETIC_LOGOUT_UNVERIFIED",file=sys.stderr)


def main(args):
    env=dict(os.environ)
    try:
        if len(args)!=2:
            raise CutoverBlocked("Exact candidate and holding package required")
        source,issuer,reviewed=require_context(env)
        import oci
        from identity_staging_provision import read_consumer_proof
        reader=preflight.Reader({"CLOUDFLARE_ACCOUNT_ID":env["CLOUDFLARE_ACCOUNT_ID"],
                                 "CLOUDFLARE_API_TOKEN":env["CLOUDFLARE_INVENTORY_READ_TOKEN"]})
        writer=portal.CloudflareClient(env)
        result=execute(reader,writer,env=env,candidate=Path(args[0]),directory=Path(args[1]),
                       source=source,issuer=issuer,reviewed=reviewed,
                       session=Session(),read_custody=lambda:read_consumer_proof(oci,env,"universe-portal"),
                       holding_sha=env.get("PORTAL_HOLDING_SHA") or None,
                       resume_bound=env.get("PORTAL_CUTOVER_CONFIRM")==RESUME_BOUND)
        print("PORTAL_PROTECTED_PUBLISHED "+json.dumps(result,sort_keys=True))
        return 0
    except Exception as exc:
        # Only known exact messages; no raw provider response, tokens, UUIDs.
        labels={
            "Explicit reviewed first staging cutover required":"dispatch-admission",
            "Independent existing Pages credentials required":"provider-credentials",
            "Explicit dedicated portal test account required":"synthetic-account",
            "Reviewed Infra source superseded":"source-superseded",
            "Reviewed portal predecessor or binding changed":"predecessor-or-binding-changed",
            "Exact existing holding source required":"holding-source",
            "Existing holding identity or binding changed":"holding-or-binding-changed",
            "Bound resume requires exact holding":"holding-source",
            "Live deny-only predecessor not verified":"holding-not-verified",
            "Portal predecessor changed before holding":"predecessor-changed",
            "Pages upload outcome uncertain; inspect before retry":"upload-uncertain",
            "New canonical deployment not verified":"canonical-unverified",
            "Protected cutover failed; deny-only rollback unverified":"rollback-unverified-stop",
            "Protected cutover failed; deny-only rollback verified":"deny-only-rollback-verified",
        }
        code=labels.get(str(exc),"unclassified") if isinstance(exc,CutoverBlocked) else "unclassified"
        print("PORTAL_PROTECTED_CUTOVER_BLOCKED reason="+code+" type="+type(exc).__name__,file=sys.stderr)
        return 1


if __name__=="__main__":
    sys.exit(main(sys.argv[1:]))
