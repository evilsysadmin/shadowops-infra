#!/usr/bin/env python3
"""Automatic staging-only publisher. Reuses the reviewed protected update engine."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import portal_auto_admission as signal
import portal_identity_ready as identity
import portal_main_admission as admission
import portal_protected_update as update
import portal_protected_cutover as cutover
import portal_protected_predecessor as predecessor
import portal_protected_release as sealed
import portal_cutover_preflight as preflight
import portal_pages as portal
from portal_test_session import Session

# Pin the reviewed live staging Identity source. An Identity upgrade requires
# a reviewed pin update; do not silently trust an arbitrary live revision.
# Signed upgrade receipt: Infra run 51466287327, image digest
# sha256:98d555e54a4128dd06206728cd29f44b6c2909e01d0bc8c5df8a165bab20ca9d.
# Independently rechecked release, exact portal callback and public Ed25519 JWKS.
IDENTITY_SHA="c0dcec4e9412c5ac80174585bbf05dbfb3c83c3a"


class AutoBlocked(ValueError):
    pass


def admit(env,event,head,*,inspect=signal.inspect):
    source=env.get("PORTAL_AUTO_SOURCE_SHA","")
    if (env.get("GITHUB_REPOSITORY")!=admission.REPO
            or env.get("GITHUB_EVENT_NAME")!="workflow_run"
            or env.get("GITHUB_REF")!="refs/heads/main"
            or env.get("GITHUB_RUN_ATTEMPT")!="1"
            or env.get("PORTAL_AUTO_STAGING_DISABLED","") not in ("","false")
            or not admission.SHA.fullmatch(source) or head!=source):
        raise AutoBlocked("execution-context")
    result=inspect(event)
    if result["source_sha"]!=source or result["writes"]!=0 or result["publication_authorized"] is not False:
        raise AutoBlocked("signal-mismatch")
    return result


def prior(current,source,manifest_digest,*,api=admission.api):
    pair,message,bound,_=current
    previous=pair[0]
    match=predecessor.MESSAGE.fullmatch(message) if isinstance(message,str) else None
    if not bound or not isinstance(previous,str) or not admission.SHA.fullmatch(previous) or not match:
        raise AutoBlocked("unprotected-predecessor")
    if previous==source:
        if match.group(1)!=manifest_digest:
            raise AutoBlocked("same-source-different-bytes")
    else:
        compare=api("repos/"+admission.REPO+"/compare/"+previous+"..."+source)
        if (compare.get("status")!="ahead" or compare.get("merge_base_commit",{}).get("sha")!=previous
                or compare.get("base_commit",{}).get("sha")!=previous):
            raise AutoBlocked("backward-or-foreign-source")
    return previous,message


def publish(reader,writer,env,candidate,source,session,*,snapshot=cutover.snapshot,
            seal=sealed.verify,execute=update.execute,api=admission.api):
    if reader.account!=writer.account:
        raise AutoBlocked("provider-scope")
    # Verify sealed candidate and exact protected canonical identity before
    # deriving the same predecessor contract as the manual update. The
    # shared engine rechecks canonical, source fence and authenticated bytes
    # immediately before its sole upload.
    seal(candidate,source)
    digest=hashlib.sha256((candidate/"release.json").read_bytes()).hexdigest()
    previous,message=prior(snapshot(reader),source,digest,api=api)
    return execute(reader,writer,env=env,candidate=candidate,source=source,
                   issuer=IDENTITY_SHA,previous_sha=previous,previous_message=message,
                   session=session)


def blocked_reason(exc):
    known={"argument","execution-context","signal-mismatch","provider-scope",
           "provider-credentials","unprotected-predecessor","same-source-different-bytes",
           "backward-or-foreign-source"}
    label=str(exc) if isinstance(exc,AutoBlocked) and str(exc) in known else "shared-update-blocked"
    # Preserve fixed shared-engine rollback/contestation markers only.
    if isinstance(exc,update.UpdateBlocked) and str(exc) in {
        "protected-rollback-verified","rollback-unverified","source-superseded",
        "predecessor-drift","foreign-canonical","upload-outcome-unverified",
        "synthetic-logout-unverified","candidate-changed","predecessor-receipt"}:
        label=str(exc)
    if isinstance(exc,identity.IdentityNotReady):
        return "identity-source-mismatch" if str(exc)=="Live Identity source revision differs" else "identity-prerequisite-blocked"
    return label


def main(args):
    env=dict(os.environ)
    try:
        if len(args)!=1:
            raise AutoBlocked("argument")
        head=subprocess.check_output(["git","rev-parse","HEAD"],text=True,timeout=10).strip()
        event=json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text())
        result=admit(env,event,head)
        if args[0]=="--admit":
            print("PORTAL_AUTO_BUILD_ADMITTED source="+result["source_sha"])
            return 0
        read,write=(env.get(key,"") for key in ("CLOUDFLARE_INVENTORY_READ_TOKEN","CLOUDFLARE_API_TOKEN"))
        if not read or not write or read==write:
            raise AutoBlocked("provider-credentials")
        cutover.require_synthetic_account(env)
        reader=preflight.Reader({"CLOUDFLARE_ACCOUNT_ID":env["CLOUDFLARE_ACCOUNT_ID"],
                                 "CLOUDFLARE_API_TOKEN":read})
        writer=portal.CloudflareClient(env)
        receipt=publish(reader,writer,env,Path(args[0]),result["source_sha"],Session())
        receipt.update({"ci_run":result["ci_run"],"ci_attempt":result["ci_attempt"]})
        print("PORTAL_AUTO_PROTECTED_PUBLISHED "+json.dumps(receipt,sort_keys=True))
        return 0
    except Exception as exc:
        label=blocked_reason(exc)
        print("PORTAL_AUTO_PROTECTED_BLOCKED reason="+label,file=sys.stderr)
        return 1


if __name__=="__main__":
    sys.exit(main(sys.argv[1:]))
