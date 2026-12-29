#!/usr/bin/env python3
"""Allow exact portal release after unrelated Infra main merges only.

Never promote if current main changed portal code, release code, relevant tests
or the Pages workflow; reject ambiguous, divergent or truncated comparisons.
"""
import json
import os
import re
import subprocess
import sys

REPO="evilsysadmin/shadowops-infra"
SHA=re.compile(r"^[a-f0-9]{40}$")
WATCH=("portal/","scripts/portal_","tests/test_portal_",".github/workflows/portal-")
# Only these game-specific probes are excluded from portal source lineage.
# Neither Vite nor the portal browser suite imports them. Their own workflows
# retain exact source/signature admission; no broad scripts/tests exclusion.
SYNTHETIC_GAME_ONLY={
    "portal/scripts/registered-auth-browser.mjs",
    "portal/scripts/tactical-relay-browser.mjs",
    "portal/scripts/tactics-staging-browser-verify.mjs",
    "portal/scripts/pawn-staging-browser-presence.mjs",
    "portal/tests/registered-auth-browser.test.mjs",
    "portal/tests/tactics-staging-browser-verify.test.mjs",
    "portal/tests/pawn-staging-browser-presence.test.mjs",
}
EXACT={
    ".github/workflows/shadowops-portal-ci.yml",
    # The protected candidate includes rendered Identity Worker bytes and
    # depends on the exact staging audience. These are portal release inputs,
    # even when the static portal source tree is unchanged.
    "edge/portal-identity-gate.mjs",
    "edge/protected-web-identity-gate.template.mjs",
    "scripts/project_identity_worker.py",
    "scripts/project_onboarding.py",
    "config/identity/platform-contract.json",
    "scripts/project_registered_identity.py",
    "scripts/identity_staging_live_admission.py",
    "scripts/staging_dispatch.py",
    "services/identity/issuance/applications.go",
}

def check(candidate,current,compare=None):
    if not SHA.fullmatch(candidate) or not SHA.fullmatch(current):
        raise ValueError("Invalid immutable SHA")
    if candidate==current:return "same-sha"
    if not isinstance(compare,dict) or compare.get("status")!="ahead":
        raise ValueError("Candidate is not an ancestor of current main")
    files=compare.get("files")
    if not isinstance(files,list) or len(files)>=300 or not isinstance(compare.get("total_commits"),int) or compare["total_commits"]>100:
        raise ValueError("Diff evidence incomplete or too large")
    for f in files:
        if not isinstance(f,dict) or not isinstance(f.get("filename"),str):
            raise ValueError("Malformed compare file")
        for name in [f["filename"],f.get("previous_filename","")]:
            if name not in SYNTHETIC_GAME_ONLY and (name in EXACT or any(name.startswith(prefix) for prefix in WATCH)):
                raise ValueError("Portal source or publisher superseded: "+name)
    return "unrelated-infra-only"

def api(path):
    raw=subprocess.check_output(["gh","api",path],stderr=subprocess.DEVNULL,timeout=30)
    return json.loads(raw)

def main():
    candidate=os.environ.get("GITHUB_SHA","")
    if not SHA.fullmatch(candidate):raise ValueError("Missing immutable checkout SHA")
    current=api("repos/"+REPO+"/commits/main").get("sha","")
    compare=None if current==candidate else api(f"repos/{REPO}/compare/{candidate}...{current}")
    print("SHADOWOPS_PORTAL_MAIN_ADMISSION "+check(candidate,current,compare))

if __name__=="__main__":
    try:main()
    except (ValueError,OSError,subprocess.SubprocessError) as e:
        print("SHADOWOPS_PORTAL_SUPERSEDED "+str(e),file=sys.stderr)
        raise SystemExit(1)
