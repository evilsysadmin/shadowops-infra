#!/usr/bin/env python3
"""Verify the exact staging portal without following redirects or leaking sessions.

The guest check does not need a credential. The signed-in check requires a
fresh token for an explicitly authorized synthetic subject, supplied on stdin.
Neither mode emits response bodies, session material or opaque history URLs.
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
from http.cookies import SimpleCookie
import json
from pathlib import Path
import re
import ssl
import sys
import time
import urllib.error
import urllib.request

from portal_protected_release import verify, MAX_FILE

HOST = "https://staging.shadowops.dpdns.org"
ALIAS = "https://shadowops-universe-staging.pages.dev"
LOGIN = b"https://id-staging.shadowops.dpdns.org/login?app=universe-portal"
COOKIE = "__Host-universe_portal_staging"
SESSION = "/api/universe-portal/session"
SUBJECT = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
TOKEN = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\Z")


class ReceiptBlocked(ValueError):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


@dataclass(frozen=True)
class Response:
    status: int
    headers: object
    body: bytes


def request(origin, path, method, *, limit=16384, token=None, body=None):
    if (origin not in (HOST, ALIAS) or not path.startswith("/") or path.startswith("//")
            or "?" in path or "#" in path or "\\" in path):
        raise ReceiptBlocked("Unexpected probe destination")
    if token is not None and origin != HOST:
        raise ReceiptBlocked("Never forward a session to an alias")
    if method not in ("GET", "HEAD") and (method != "POST" or origin != HOST or path != SESSION):
        raise ReceiptBlocked("Unexpected probe method")
    headers = {"Accept-Encoding": "identity", "Cache-Control": "no-cache",
               "User-Agent": "ShadowOps-Protected-Portal-Receipt/1"}
    if token is not None:
        headers["Cookie"] = COOKIE + "=" + token
    if body is not None:
        headers["Origin"] = HOST
        headers["Content-Type"] = "application/json"
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), NoRedirect())
    req = urllib.request.Request(origin + path, method=method, headers=headers, data=body)
    try:
        try:
            response = opener.open(req, timeout=8)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            data = response.read(limit + 1)
            if len(data) > limit:
                error=ReceiptBlocked("Probe body exceeded expected budget")
                error.http_status=response.code
                raise error
            return Response(response.code, response.headers, data)
    except (OSError, urllib.error.URLError, TimeoutError):
        raise ReceiptBlocked("Portal HTTPS probe unavailable") from None


def require(response, code):
    if (response.status != code or "no-store" not in
            [item.strip().lower() for item in response.headers.get("Cache-Control", "").split(",")]):
        raise ReceiptBlocked("Portal status or cache boundary differs")


def asset_paths(manifest):
    paths = ["/" + name for name in manifest["files"]
             if name not in ("index.html", "_headers", "_worker.js")]
    # Bound fresh-session traffic; if the distribution grows, explicitly
    # revise the verification budget rather than silently testing a subset.
    if not 1 <= len(paths) <= 64:
        raise ReceiptBlocked("Portal asset probe budget exceeded")
    return sorted(paths)


def guest(manifest, get=request, *, pause=time.sleep, clock=time.monotonic,
          attempts=8, max_wait=90):
    paths = ["/", "/index.html", "/release.json", *asset_paths(manifest)]
    targets = [(origin, path, method) for origin in (HOST, ALIAS)
               for path in paths for method in ("GET", "HEAD")]
    targets.append((HOST,"/_shadowops/session.js","GET"))

    def probe(target):
        origin,path,method=target
        prefix="canonical" if origin==HOST else "main-alias"
        kind={"/":"root","/index.html":"index","/release.json":"manifest",
              "/_shadowops/session.js":"bootstrap"}.get(path,"asset")
        expected=404 if origin==ALIAS else 200 if kind=="bootstrap" else 401
        code="none"
        previous_holding="no"
        unsafe=False
        try:
            response=get(origin,path,method)
            code=str(response.status) if type(response.status) is int and 100<=response.status<=599 else "invalid"
            if response.headers.get("X-ShadowOps-Holding-Shell")=="deny-only-v1":
                previous_holding="yes"
            if response.status!=expected:
                reason="status"
                # An unexpected success/redirect might expose bytes. Never
                # spend the convergence window on that condition.
                unsafe=200<=response.status<400
            elif "no-store" not in [x.strip().lower() for x in response.headers.get("Cache-Control","").split(",")]:
                reason="cache"
            elif origin==HOST and kind in ("root","index") and method=="GET" and (
                    LOGIN not in response.body or b"/_shadowops/session.js" not in response.body):
                reason="login-shell"
                unsafe=True
            elif origin==HOST and kind=="bootstrap" and b"/api/universe-portal/session" not in response.body:
                reason="bootstrap"
                unsafe=True
            else:
                return None
        except ReceiptBlocked as exc:
            value=getattr(exc,"http_status",None)
            if type(value) is int and 100<=value<=599:
                code=str(value)
                unsafe=True
                reason="unexpected-body-size"
            else:
                reason="transport"
        # Finite categories; no opaque aliases, asset names, response bodies,
        # cookies or tokens are printed.
        return (prefix,kind,method,code,reason,previous_holding,unsafe)

    # A complete fresh successful matrix is mandatory. Read-only retries
    # absorb transient edge propagation without weakening any expectation.
    deadline=clock()+max_wait
    for attempt in range(attempts):
        with ThreadPoolExecutor(max_workers=6) as pool:
            failures=[item for item in pool.map(probe,targets) if item is not None]
        if not failures:
            print("PORTAL_GUEST_MATRIX_VERIFIED attempt="+str(attempt+1),flush=True)
            return len(targets)
        for scope,kind,method,status,reason,old,unsafe in sorted(set(failures)):
            print("PORTAL_GUEST_PROBE_BLOCKED scope="+scope+" kind="+kind+
                  " method="+method+" status="+status+" reason="+reason+
                  " holding="+old+" unsafe="+("true" if unsafe else "false"),flush=True)
        if any(failure[-1] for failure in failures):
            raise ReceiptBlocked("Potential guest exposure; no convergence retry")
        if attempt+1==attempts or clock()>=deadline:
            break
        delay=min(8,max(0,deadline-clock()))
        print("PORTAL_GUEST_CONVERGENCE_WAIT attempt="+str(attempt+1),flush=True)
        pause(delay)
        if clock()>=deadline:
            break
    raise ReceiptBlocked("Complete protected guest matrix not verified within convergence budget")


def session_body(response, expected):
    require(response, 200)
    result = json.loads(response.body)
    if (not isinstance(result, dict) or result.get("identity") != "universe-portal"
            or result.get("subject") != expected):
        raise ReceiptBlocked("Synthetic portal session not proven")


def signed_in(manifest, root, token, expected_subject, get=request):
    if (not isinstance(token, str) or not 1 <= len(token) <= 8192
            or not TOKEN.fullmatch(token) or not SUBJECT.fullmatch(expected_subject)):
        raise ReceiptBlocked("Explicit fresh synthetic Identity session required")
    print("PORTAL_AUTH_PHASE session-exchange",flush=True)
    response = get(HOST, SESSION, "POST", body=json.dumps({"token": token}).encode())
    session_body(response, expected_subject)
    cookies = SimpleCookie()
    cookies.load(response.headers.get("Set-Cookie", ""))
    if set(cookies) != {COOKIE}:
        raise ReceiptBlocked("Expected dedicated host cookie")
    morsel = cookies[COOKIE]
    if (morsel.value != token or morsel["domain"] or morsel["path"] != "/"
            or not morsel["secure"] or not morsel["httponly"]
            or morsel["samesite"].lower() != "lax"
            or not morsel["max-age"].isdigit()
            or not 0 < int(morsel["max-age"]) <= 120):
        raise ReceiptBlocked("Portal cookie boundary differs")
    print("PORTAL_AUTH_PHASE session-cookie",flush=True)
    session_body(get(HOST, SESSION, "GET", token=token), expected_subject)
    expected_release = (root / "release.json").read_bytes()
    print("PORTAL_AUTH_PHASE manifest",flush=True)
    release = get(HOST, "/release.json", "GET", limit=len(expected_release), token=token)
    require(release, 200)
    if release.body != expected_release:
        raise ReceiptBlocked("Authenticated portal release manifest differs")
    paths = {"/": manifest["files"]["index.html"]}
    paths.update({path: manifest["files"][path[1:]] for path in asset_paths(manifest)})

    def verify_asset(item):
        path, digest = item
        name = "index.html" if path == "/" else path[1:]
        size = (root / name).stat().st_size
        if not 0 < size <= MAX_FILE:
            raise ReceiptBlocked("Unexpected asset probe size")
        data = get(HOST, path, "GET", limit=size, token=token)
        require(data, 200)
        if len(data.body) != size or hashlib.sha256(data.body).hexdigest() != digest:
            raise ReceiptBlocked("Authenticated portal asset digest differs")

    print("PORTAL_AUTH_PHASE exact-assets",flush=True)
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(verify_asset, paths.items()))
    return len(paths) + 3


def main(args):
    try:
        if len(args) not in (3, 4):
            return 64
        action, root, sha = args[:3]
        if (action == "guest" and len(args) != 3) or (action == "authenticated" and len(args) != 4):
            return 64
        root = Path(root)
        manifest = verify(root, sha)
        if action == "guest":
            count = guest(manifest)
            marker = "PORTAL_STAGING_GUEST_VERIFIED"
        elif action == "authenticated":
            token = sys.stdin.readline(8194).rstrip("\r\n")
            count = signed_in(manifest, root, token, args[3])
            marker = "PORTAL_STAGING_AUTHENTICATED_SHA_VERIFIED"
        else:
            return 64
        print(marker + " sha=" + sha + " checks=" + str(count))
        return 0
    except Exception:
        # Fixed marker; cookie, token, subject, provider responses and paths
        # are never printed, including on malformed or expired credentials.
        print("PORTAL_STAGING_RECEIPT_BLOCKED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
