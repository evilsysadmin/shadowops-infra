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
    pass

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def make_requester():
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPCookieProcessor(jar))
    def request(path, body=None):
        data = None if body is None else json.dumps(body).encode()
        headers = {"Cache-Control":"no-cache"}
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
    expected = env.get("INVITE_IDENTITY_SHA","")
    username,pwd,code = (env.get(key,"") for key in ("PORTAL_TEST_USERNAME","PORTAL_TEST_PASSWORD","SHADOWOPS_STAGING_INVITE_CODE"))
    # Refuse personal accounts and missing/invalid secrets.
    if not SHA.fullmatch(expected) or username != "portal_e2e" or not 15 <= len(pwd) <= 1024 or not re.fullmatch(r"[!-~]{16,128}",code):
        raise VerifyBlocked("configuration")
    request = request or make_requester()
    def release():
        status,body=request("/api/identity/release")
        if status != 200 or len(body)>4096 or json.loads(body) != {"service":"shadowops-identity","environment":"staging","source_sha":expected}:
            raise VerifyBlocked("release")
    def require(path,body,status):
        if request(path,body)[0] != status:
            raise VerifyBlocked(path.rsplit("/",1)[-1]+"-unexpected-status")
    release()
    credentials={"username":username,"password":pwd}
    # Prove the synthetic account exists before any duplicate-registration
    # probe. Never intentionally create a new live account.
    require("/api/identity/login",credentials,204)
    try:
        wrong=secrets.token_urlsafe(32)
        if hashlib.sha256(wrong.encode()).digest()==hashlib.sha256(code.encode()).digest():
            raise VerifyBlocked("random-fixture-collision")
        require("/api/identity/register",credentials,401)
        require("/api/identity/register",{**credentials,"inviteCode":wrong},401)
        require("/api/identity/register",{**credentials,"inviteCode":code},409)
    finally:
        require("/api/identity/logout",{},204)
    release()
    return "STAGING_INVITATION_VERIFIED source_sha="+expected+" absent=401 wrong=401 correct_existing=409 existing_login=204 logout=204"


def main():
    try:
        print(verify(os.environ))
        return 0
    except Exception:
        print("STAGING_INVITATION_VERIFY_BLOCKED",file=sys.stderr)
        return 1


if __name__=="__main__":
    sys.exit(main())
