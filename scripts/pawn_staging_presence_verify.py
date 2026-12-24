#!/usr/bin/env python3
"""Verify the live Pawn presence transport with only the dedicated staging fixture."""
import json
import os
import re
import sys
import urllib.error
import urllib.request
from http.cookies import SimpleCookie

IDENTITY = "https://id-staging.shadowops.dpdns.org"
PAWN = "https://staging.pawnaction.shadowops.dpdns.org"
SSO_COOKIE = "__Host-shadowops_sso_staging"
PAWN_COOKIE = "__Host-pawnaction_staging"
SHA = re.compile(r"[a-f0-9]{40}\Z")
RELEASE = re.compile(r"[a-f0-9]{16}\Z")
NUMBER = re.compile(r"[1-9][0-9]{0,18}\Z")
TOKEN = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\Z")
HANDLE = re.compile(r"[A-Za-z0-9_-]{47}\Z")
CONFIRM = "VERIFY_PAWN_STAGING_PRESENCE"

# Every endpoint, method and Origin is fixed; no arbitrary URLs or redirect.
# Only release/token responses are read. In particular an unexpected admin
# success never reads or records the private inventory body.
ROUTES = {
    "identity-release": (IDENTITY, "/api/identity/release", "GET", None, True),
    "login": (IDENTITY, "/api/identity/login", "POST", IDENTITY, False),
    "logout": (IDENTITY, "/api/identity/logout", "POST", IDENTITY, False),
    "admin": (IDENTITY, "/api/identity/admin/accounts", "POST", IDENTITY, False),
    "token": (IDENTITY, "/api/identity/token", "POST", PAWN, True),
    "exchange": (PAWN, "/api/pawn-action/session", "POST", PAWN, False),
    "release": (PAWN, "/", "HEAD", None, False),
    "presence": (PAWN, "/api/pawn-action/presence", "POST", PAWN, False),
    "cross-origin": (PAWN, "/api/pawn-action/presence", "POST", IDENTITY, False),
}


class Blocked(ValueError):
    def __init__(self, phase, status=None):
        self.phase = phase
        self.status = status if type(status) is int and 100 <= status <= 599 else None
        super().__init__("presence verification blocked")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request(route, payload=None, *, credential=None):
    host, path, method, origin, read = ROUTES[route]
    headers = {"Cache-Control": "no-cache", "Accept": "application/json",
               "User-Agent": "ShadowOps-Pawn-Synthetic-Receipt/1"}
    if origin:
        headers.update({"Origin": origin, "Content-Type": "application/json"})
    if credential is not None:
        name, pattern = (SSO_COOKIE, HANDLE) if host == IDENTITY else (PAWN_COOKIE, TOKEN)
        if not pattern.fullmatch(credential) or len(credential) > 3500:
            raise Blocked("credential-shape")
        headers["Cookie"] = name + "=" + credential
    data = json.dumps(payload).encode() if method == "POST" else None
    req = urllib.request.Request(host + path, method=method, headers=headers, data=data)
    try:
        try:
            response = urllib.request.build_opener(NoRedirect()).open(req, timeout=12)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            body = response.read(8193) if read and response.code == 200 else b""
            if len(body) > 8192:
                raise Blocked("response-size")
            return response.code, response.headers, body
    except (OSError, TimeoutError, urllib.error.URLError):
        raise Blocked("transport") from None


def cookie(headers, name, pattern, expected=None):
    jar = SimpleCookie()
    jar.load(headers.get("Set-Cookie", ""))
    if set(jar) != {name}:
        raise Blocked("cookie-boundary")
    item = jar[name]
    if (not pattern.fullmatch(item.value) or len(item.value) > 3500
            or (expected is not None and item.value != expected)
            or item["domain"] or item["path"] != "/" or not item["secure"]
            or not item["httponly"] or item["samesite"].lower() != "lax"):
        raise Blocked("cookie-boundary")
    return item.value


def verify(env, *, call=request):
    infra, identity, release = (env.get(key, "") for key in
                                ("GITHUB_SHA", "PRESENCE_IDENTITY_SHA", "PRESENCE_PAWN_RELEASE"))
    if (env.get("GITHUB_REPOSITORY") != "evilsysadmin/shadowops-infra"
            or env.get("GITHUB_REPOSITORY_ID") != "1421049151"
            or env.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or env.get("GITHUB_REF") != "refs/heads/main"
            or env.get("GITHUB_RUN_ATTEMPT") != "1"
            or env.get("PRESENCE_CONFIRM") != CONFIRM
            or not SHA.fullmatch(infra) or not SHA.fullmatch(identity)
            or not RELEASE.fullmatch(release)):
        raise Blocked("context")
    request_id, dispatch_infra = (env.get(key, "") for key in
                                  ("PRESENCE_REQUEST_ID", "PRESENCE_INFRA_SHA"))
    actor = env.get("GITHUB_ACTOR")
    if request_id or dispatch_infra:
        if not NUMBER.fullmatch(request_id) or dispatch_infra != infra or actor != "github-actions[bot]":
            raise Blocked("dispatch-context")
    elif actor != "evilsysadmin":
        raise Blocked("manual-owner")
    username, password = env.get("PORTAL_TEST_USERNAME", ""), env.get("PORTAL_TEST_PASSWORD", "")
    if username != "portal_e2e" or not 15 <= len(password) <= 1024:
        raise Blocked("fixture")

    def require(phase, route, status, payload=None, credential=None):
        try:
            observed, headers, body = call(route, payload, credential=credential)
        except Blocked:
            raise Blocked(phase + "-transport") from None
        if observed != status or "no-store" not in headers.get("Cache-Control", "").lower():
            raise Blocked(phase, observed)
        return headers, body

    def identity_receipt(phase):
        _, body = require(phase, "identity-release", 200)
        if json.loads(body) != {"service":"shadowops-identity", "environment":"staging", "source_sha":identity}:
            raise Blocked(phase)

    def pawn_receipt(phase, session):
        headers, _ = require(phase, "release", 200, credential=session)
        metrics = [item.strip() for item in headers.get("Server-Timing", "").split(",")]
        pawn_metrics = [item for item in metrics if item.split(";",1)[0].strip() == "pawn-release"]
        if (headers.get("X-Pawn-Action-Release") != release
                or pawn_metrics != ['pawn-release;desc="' + release + '"']):
            raise Blocked(phase)

    identity_receipt("identity-before")
    require("guest-admin", "admin", 401, {"limit": 1})
    require("guest-presence", "presence", 401, {"phase": "playing"})
    headers, _ = require("login", "login", 204, {"username": username, "password": password})
    handle = cookie(headers, SSO_COOKIE, HANDLE)
    session = None
    try:
        # Never inspect returned account data, including on an unexpected 200.
        require("ordinary-admin", "admin", 401, {"limit": 1}, handle)
        _, body = require("token", "token", 200, {}, handle)
        value = json.loads(body)
        token = value.get("token") if isinstance(value, dict) and set(value) == {"token"} else None
        if not isinstance(token, str) or not TOKEN.fullmatch(token) or len(token) > 3500:
            raise Blocked("token-shape")
        response, _ = require("exchange", "exchange", 200, {"token": token})
        session = cookie(response, PAWN_COOKIE, TOKEN, token)
        pawn_receipt("pawn-before", session)
        require("cross-origin", "cross-origin", 403, {"phase": "playing"}, session)
        require("invalid-phase", "presence", 400, {"phase": "invalid"}, session)
        require("heartbeat", "presence", 204, {"phase": "playing"}, session)
        pawn_receipt("pawn-after", session)
    finally:
        require("logout", "logout", 204, {}, handle)
    # A host cookie still in the client cannot heartbeat after central revocation.
    require("revoked-presence", "presence", 401, {"phase": "playing"}, session)
    identity_receipt("identity-after")
    return ("PAWN_STAGING_PRESENCE_VERIFIED identity_sha=" + identity + " pawn_release=" + release
            + " guest=401 ordinary_admin=401 cross_origin=403 invalid=400 heartbeat=204 logout=204 revoked=401")


def main():
    try:
        print(verify(os.environ))
        if os.environ.get("PRESENCE_REQUEST_ID"):
            print("STAGING_DISPATCH_PAWN_PRESENCE_VERIFIED request_id=" + os.environ["PRESENCE_REQUEST_ID"]
                  + " infra_sha=" + os.environ["PRESENCE_INFRA_SHA"]
                  + " identity_sha=" + os.environ["PRESENCE_IDENTITY_SHA"]
                  + " pawn_release=" + os.environ["PRESENCE_PAWN_RELEASE"])
        return 0
    except Blocked as error:
        # All phases are constants from this file, never remote values.
        status = f" http={error.status}" if error.status is not None else ""
        print(f"PAWN_STAGING_PRESENCE_BLOCKED phase={error.phase}{status}",file=sys.stderr)
        return 1
    except Exception:
        print("PAWN_STAGING_PRESENCE_BLOCKED phase=unexpected",file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
