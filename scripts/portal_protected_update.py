#!/usr/bin/env python3
"""Manually reviewed, protected-to-protected staging portal update.

Only the exact previously observed protected deployment is eligible for
rollback. No Identity custody/binding writes, holding upload or apex release.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

import portal_main_admission as admission
import portal_protected_cutover as cutover
import portal_protected_predecessor as predecessor
import portal_protected_release as sealed
import portal_staging_receipt as receipt
import portal_identity_ready as identity
import portal_cutover_preflight as preflight
import portal_pages as portal
import project_pages_inventory as pages
from portal_test_session import Session

CONFIRM="UPDATE_PROTECTED_PORTAL_STAGING"
SHA=re.compile(r"[a-f0-9]{40}\Z")
HALF=re.compile(r"[a-f0-9]{32}\Z")

class UpdateBlocked(ValueError):
    pass


def require_context(env):
    source,issuer,previous=(env.get(key,"") for key in ("GITHUB_SHA","PORTAL_IDENTITY_SHA","PORTAL_PREVIOUS_SHA"))
    left,right=(env.get(key,"") for key in ("PORTAL_PREVIOUS_DIGEST_A","PORTAL_PREVIOUS_DIGEST_B"))
    if (env.get("GITHUB_REPOSITORY")!=admission.REPO
            or env.get("GITHUB_EVENT_NAME")!="workflow_dispatch"
            or env.get("GITHUB_REF")!="refs/heads/main"
            or env.get("GITHUB_RUN_ATTEMPT")!="1"
            or env.get("PORTAL_UPDATE_CONFIRM")!=CONFIRM
            or env.get("REVIEWED_INFRA_SHA")!=source
            or not all(SHA.fullmatch(value) for value in (source,issuer,previous))
            or not all(HALF.fullmatch(value) for value in (left,right))
            or previous==source):
        raise UpdateBlocked("dispatch-admission")
    read,write=(env.get(key,"") for key in ("CLOUDFLARE_INVENTORY_READ_TOKEN","CLOUDFLARE_API_TOKEN"))
    if not read or not write or read==write:
        raise UpdateBlocked("provider-credentials")
    cutover.require_synthetic_account(env)
    return source,issuer,previous,"PORTAL_PROTECTED sha256:"+left+right


def source_fence(source):
    current=admission.api("repos/"+admission.REPO+"/commits/main").get("sha","")
    comparison=None if current==source else admission.api("repos/"+admission.REPO+"/compare/"+source+"..."+current)
    try:
        admission.check(source,current,comparison)
    except ValueError:
        raise UpdateBlocked("source-superseded") from None


AUTH_READ_RETRY_DELAYS=(5,10)


def candidate_receipt(manifest,candidate,session,*,previous_digest=None,previous_index_digest=None,
                      guest=receipt.guest,signed_in=receipt.signed_in,sleep=time.sleep,recheck=lambda:None):
    subject=None
    for attempt in range(len(AUTH_READ_RETRY_DELAYS)+1):
        if attempt:
            # Never repeat an upload, accept a stale byte or continue observing
            # a foreign canonical deployment. Only retry an explicitly
            # classified transient authenticated receipt after a bounded wait.
            print("PORTAL_UPDATE_AUTH_CONVERGENCE_RETRY attempt="+str(attempt),flush=True)
            sleep(AUTH_READ_RETRY_DELAYS[attempt-1])
            recheck()
        guests=guest(manifest)
        fresh,seen=session.issue()
        if subject is not None and seen!=subject:
            raise UpdateBlocked("synthetic-subject-changed")
        subject=seen
        try:
            signed=signed_in(manifest,candidate,fresh,seen,previous_digest=previous_digest,
                             previous_index_digest=previous_index_digest)
        except receipt.AuthReceiptTransient:
            if attempt==len(AUTH_READ_RETRY_DELAYS):raise
        else:
            return guests,signed
    raise AssertionError("unreachable receipt retry state")


def observe_prior(expected,session,observe):
    token,subject=session.issue()
    result=observe(expected[0][0],expected[1],token,subject)
    if (result["sha"]!=expected[0][0]
            or result["manifest_sha256"]!=expected[1].removeprefix("PORTAL_PROTECTED sha256:")
            or not isinstance(result.get("index_sha256"),str)
            or not predecessor.DIGEST.fullmatch(result["index_sha256"])):
        raise UpdateBlocked("predecessor-receipt")
    return result


def rollback(reader,writer,previous,forward,session,*,snapshot=cutover.snapshot,
             observe=predecessor.observe,sleep=time.sleep):
    current=snapshot(reader)
    if current not in (previous,forward):
        raise UpdateBlocked("foreign-canonical")
    if current==forward:
        target=pages.canonical_deployment_id(previous[0][1])
        path="/accounts/"+writer.account+"/pages/projects/"+portal.PROJECT+"/deployments/"+target+"/rollback"
        try:
            status,result=writer.request("POST",path)
            if status!=200 or not isinstance(result,dict) or result.get("id")!=target:
                print("PORTAL_UPDATE_ROLLBACK_ACK_UNVERIFIED",flush=True)
        except Exception:
            print("PORTAL_UPDATE_ROLLBACK_ACK_UNVERIFIED",flush=True)
    # Metadata then actual guest/authenticated byte proof; never retry POST.
    for attempt in range(12):
        try:
            current=snapshot(reader)
        except Exception:
            if attempt==11:
                raise UpdateBlocked("rollback-unverified") from None
            sleep(5)
            continue
        if current not in (previous,forward):
            raise UpdateBlocked("foreign-canonical")
        if current==previous:
            try:
                result=observe_prior(previous,session,observe)
            except Exception:
                print("PORTAL_UPDATE_ROLLBACK_CONVERGENCE_WAIT",flush=True)
            else:
                try:
                    confirmed=snapshot(reader)
                except Exception:
                    if attempt==11:
                        raise UpdateBlocked("rollback-unverified") from None
                    sleep(5)
                    continue
                if confirmed!=previous:
                    raise UpdateBlocked("foreign-canonical")
                return result
        if attempt!=11:
            sleep(5)
    raise UpdateBlocked("rollback-unverified")


def execute(reader,writer,*,env,candidate,source,issuer,previous_sha,previous_message,session,
            fence=source_fence,identity_ready=identity.ready,snapshot=cutover.snapshot,
            seal=sealed.verify,upload=cutover.upload,wait_page=cutover.await_canonical,
            observe=predecessor.observe,verify_candidate=candidate_receipt,restore=rollback):
    if reader.account!=writer.account:
        raise UpdateBlocked("provider-scope")
    fence(source)
    manifest=seal(candidate,source)
    manifest_digest=hashlib.sha256((candidate/"release.json").read_bytes()).hexdigest()
    message="PORTAL_PROTECTED sha256:"+manifest_digest
    previous=snapshot(reader)
    if not previous[2]:
        raise UpdateBlocked("binding-missing")
    same=previous[0][0]==source and previous[1]==message
    if not same and (previous[0][0]!=previous_sha or previous[1]!=previous_message):
        raise UpdateBlocked("predecessor-drift")
    identity_ready(issuer)
    def recheck(expected):
        fence(source)
        identity_ready(issuer)
        if snapshot(reader)!=expected:
            raise UpdateBlocked("foreign-canonical")

    session_open=False
    completed=None
    try:
        session.login(env["PORTAL_TEST_USERNAME"],env["PORTAL_TEST_PASSWORD"])
        session_open=True
        if same:
            print("PORTAL_UPDATE_PHASE already-current-read-only",flush=True)
            guest_checks,auth_checks=verify_candidate(manifest,candidate,session,recheck=lambda:recheck(previous))
            if snapshot(reader)!=previous:
                raise UpdateBlocked("foreign-canonical")
            fence(source)
        else:
            print("PORTAL_UPDATE_PHASE prior-authenticated-receipt",flush=True)
            prior_receipt=observe_prior(previous,session,observe)
            if snapshot(reader)!=previous:
                raise UpdateBlocked("predecessor-drift")
            fence(source)
            identity_ready(issuer)
            seal(candidate,source)
            if hashlib.sha256((candidate/"release.json").read_bytes()).hexdigest()!=manifest_digest:
                raise UpdateBlocked("candidate-changed")
            if snapshot(reader)!=previous:
                raise UpdateBlocked("predecessor-drift")
            fence(source)
            if snapshot(reader)!=previous:
                raise UpdateBlocked("predecessor-drift")
            print("PORTAL_UPDATE_PHASE protected-upload",flush=True)
            try:
                upload(candidate,source,message,env=env)
            except cutover.CutoverBlocked:
                # The upload may have committed; never replay it.
                print("PORTAL_UPDATE_UPLOAD_ACK_UNVERIFIED",flush=True)
            try:
                pair,bound,settings=wait_page(reader,source,message,previous[0])
            except Exception:
                # Do not mutate a canonical whose exact identity is unknown.
                raise UpdateBlocked("upload-outcome-unverified") from None
            forward=(pair,message,bound,settings)
            if (pair[0]!=source or pair==previous[0] or not bound or settings!=previous[3]
                    or snapshot(reader)!=forward):
                raise UpdateBlocked("foreign-canonical")
            try:
                print("PORTAL_UPDATE_PHASE candidate-receipt",flush=True)
                guest_checks,auth_checks=verify_candidate(manifest,candidate,session,
                    previous_digest=previous[1].removeprefix("PORTAL_PROTECTED sha256:"),
                    previous_index_digest=prior_receipt["index_sha256"],recheck=lambda:recheck(forward))
                if snapshot(reader)!=forward:
                    raise UpdateBlocked("foreign-canonical")
                fence(source)
            except Exception:
                print("PORTAL_UPDATE_FORWARD_FAILED",flush=True)
                try:
                    restored=restore(reader,writer,previous,forward,session)
                except Exception:
                    raise UpdateBlocked("rollback-unverified") from None
                if (restored["sha"]!=previous[0][0]
                        or restored["manifest_sha256"]!=previous_message.removeprefix("PORTAL_PROTECTED sha256:")):
                    raise UpdateBlocked("rollback-unverified")
                raise UpdateBlocked("protected-rollback-verified") from None
        completed={"sha":source,"manifest_sha256":manifest_digest,
                   "guest_checks":guest_checks,"authenticated_checks":auth_checks,
                   "identity_source_sha":issuer,"historical_aliases":"not-verified",
                   "publication":"already-current" if same else "uploaded",
                   "synthetic_logout":"pending"}
    finally:
        if session_open or getattr(session,"_handle",None) is not None:
            try:
                session.logout()
            except Exception:
                print("PORTAL_UPDATE_SYNTHETIC_LOGOUT_UNVERIFIED",file=sys.stderr)
                if completed is not None:
                    raise UpdateBlocked("synthetic-logout-unverified") from None
            else:
                if completed is not None:
                    completed["synthetic_logout"]="verified"
    return completed


def main(args):
    env=dict(os.environ)
    try:
        if len(args)!=1:
            raise UpdateBlocked("dispatch-admission")
        source,issuer,previous,message=require_context(env)
        reader=preflight.Reader({"CLOUDFLARE_ACCOUNT_ID":env["CLOUDFLARE_ACCOUNT_ID"],
                                 "CLOUDFLARE_API_TOKEN":env["CLOUDFLARE_INVENTORY_READ_TOKEN"]})
        writer=portal.CloudflareClient(env)
        result=execute(reader,writer,env=env,candidate=Path(args[0]),source=source,
                       issuer=issuer,previous_sha=previous,previous_message=message,session=Session())
        print("PORTAL_PROTECTED_UPDATE_PUBLISHED "+json.dumps(result,sort_keys=True))
        return 0
    except Exception as exc:
        known={"dispatch-admission","provider-credentials","provider-scope","source-superseded",
               "binding-missing","predecessor-drift","predecessor-receipt","candidate-changed",
               "foreign-canonical","upload-outcome-unverified","rollback-unverified",
               "protected-rollback-verified","synthetic-subject-changed","synthetic-logout-unverified"}
        label=str(exc) if isinstance(exc,UpdateBlocked) and str(exc) in known else "unclassified"
        print("PORTAL_PROTECTED_UPDATE_BLOCKED reason="+label+" type="+type(exc).__name__,file=sys.stderr)
        return 1


if __name__=="__main__":
    sys.exit(main(sys.argv[1:]))
