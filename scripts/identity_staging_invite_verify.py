#!/usr/bin/env python3
"""Verify staging registration on an existing, dedicated synthetic portal account."""
import hashlib
import http.cookiejar
import json
import os
import re
import secrets
import sys
import urllib.error
import urllib.request

HOST = "https://id-staging.shadowops.dpdns.org"
SHA = re.compile(r"[a-f0-9]{40}\Z")

class VerifyBlocked(ValueError):
    def __init__(self, phase, status=None):
        # Only constant phase names and numeric HTTP statuses; never response data.
        self.phase = phase
        self.status = status if type(status) is int and 100 <= status <= 599 else None
        super().__init__(phase)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def make_requester():
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPCookieProcessor(jar))
    def request(path, body=None):
        data = None if body is None else json.dumps(body).encode()
        headers = {"Cache-Control":"no-cache", "Accept":"application/json",
                   "User-Agent":"ShadowOps-Portal-Synthetic-Receipt/1"}
        if data is not None:
            headers.update({"Origin":HOST,"Content-Type":"application/json"})
        req = urllib.request.Request(HOST+path, data=data, headers=headers,
                                     method="GET" if data is None else "POST")
        try:
            with opener.open(req,timeout=12) as res:
                return res.status,res.read(4097)
        except urllib.error.HTTPError as error:
            return error.code,error.read(4097)
    return request


def verify(env, *, request=None):
    if (env.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or env.get("GITHUB_REPOSITORY") != "evilsysadmin/shadowops-infra"
            or env.get("GITHUB_REF") != "refs/heads/main"
            or env.get("INVITE_VERIFY_CONFIRM") != "VERIFY_STAGING_INVITATION"):
        raise VerifyBlocked("context")
    request_id=env.get("INVITE_DISPATCH_REQUEST","")
    infra_sha=env.get("INVITE_DISPATCH_INFRA_SHA","")
    if request_id or infra_sha:
        if (not re.fullmatch(r"[1-9][0-9]{0,18}",request_id)
                or not SHA.fullmatch(infra_sha)
                or infra_sha != env.get("GITHUB_SHA")
                or env.get("GITHUB_ACTOR") != "github-actions[bot]"
                or env.get("GITHUB_RUN_ATTEMPT") != "1"):
            raise VerifyBlocked("dispatch-context")
    expected = env.get("INVITE_IDENTITY_SHA","")
    username,pwd,code = (env.get(key,"") for key in ("PORTAL_TEST_USERNAME","PORTAL_TEST_PASSWORD","SHADOWOPS_STAGING_INVITE_CODE"))
    # Refuse personal accounts and missing/invalid secrets.
    if not SHA.fullmatch(expected) or username != "portal_e2e" or not 15 <= len(pwd) <= 1024 or not re.fullmatch(r"[!-~]{16,128}",code):
        raise VerifyBlocked("configuration")
    request = request or make_requester()
    def observed(phase, path, body=None):
        try:
            return request(path, body)
        except (OSError, TimeoutError, urllib.error.URLError):
            raise VerifyBlocked(phase+"-transport") from None
    def release(phase):
        status,body=observed(phase,"/api/identity/release")
        if status != 200:
            raise VerifyBlocked(phase,status)
        try:
            exact=len(body)<=4096 and json.loads(body) == {"service":"shadowops-identity","environment":"staging","source_sha":expected}
        except (ValueError,UnicodeError):
            exact=False
        if not exact:
            raise VerifyBlocked(phase+"-receipt")
    def require(phase,path,body,status):
        actual=observed(phase,path,body)[0]
        if actual != status:
            raise VerifyBlocked(phase,actual)
    release("release-before")
    credentials={"username":username,"password":pwd}
    # Prove the synthetic account exists before any duplicate-registration
    # probe. Never intentionally create a new live account.
    require("existing-login","/api/identity/login",credentials,204)
    try:
        wrong=secrets.token_urlsafe(32)
        if hashlib.sha256(wrong.encode()).digest()==hashlib.sha256(code.encode()).digest():
            raise VerifyBlocked("random-fixture-collision")
        # Existing login passwords may predate the current enrollment
        # policy. Use a separate ephemeral valid eight-character candidate
        # for registration of the already-proven duplicate username only.
        letters = "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(7))
        registration = {"username": username, "password": letters + "!"}
        require("invite-missing","/api/identity/register",registration,401)
        require("invite-wrong","/api/identity/register",{**registration,"inviteCode":wrong},401)
        require("invite-correct-existing","/api/identity/register",{**registration,"inviteCode":code},409)
        # With a valid invite and duplicate username, rejected passwords must
        # fail before the duplicate-name boundary. Never create an account.
        require("password-too-short","/api/identity/register",{**registration,"password":letters[:6]+"!","inviteCode":code},401)
        require("password-no-symbol","/api/identity/register",{**registration,"password":letters+"a","inviteCode":code},401)
    finally:
        require("logout","/api/identity/logout",{},204)
    release("release-after")
    return "STAGING_INVITATION_VERIFIED source_sha="+expected+" absent=401 wrong=401 correct_existing=409 existing_login=204 logout=204 min8_symbol=409 short=401 no_symbol=401"


def main():
    try:
        print(verify(os.environ))
        if os.environ.get("INVITE_DISPATCH_REQUEST"):
            print("STAGING_DISPATCH_INVITE_VERIFIED request_id="+os.environ["INVITE_DISPATCH_REQUEST"]
                  +" infra_sha="+os.environ["INVITE_DISPATCH_INFRA_SHA"]
                  +" identity_sha="+os.environ["INVITE_IDENTITY_SHA"])
        return 0
    except VerifyBlocked as error:
        # Never pass exception text or arbitrary provider values to logs.
        phases={"context","dispatch-context","configuration","random-fixture-collision",
                "release-before","release-after","release-before-receipt","release-after-receipt",
                "existing-login","invite-missing","invite-wrong","invite-correct-existing","logout","password-too-short","password-no-symbol"}
        phases |= {phase+"-transport" for phase in ("release-before","release-after",
                    "existing-login","invite-missing","invite-wrong","invite-correct-existing","logout","password-too-short","password-no-symbol")}
        phase=error.phase if error.phase in phases else "unknown"
        status=f" http={error.status}" if error.status is not None else ""
        print(f"STAGING_INVITATION_VERIFY_BLOCKED phase={phase}{status}",file=sys.stderr)
        return 1
    except Exception:
        print("STAGING_INVITATION_VERIFY_BLOCKED phase=unexpected",file=sys.stderr)
        return 1


if __name__=="__main__":
    sys.exit(main())
