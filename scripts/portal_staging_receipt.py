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


class AuthReceiptTransient(ReceiptBlocked):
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
                error.observed_bytes_at_least=len(data)
                error.encoding=response.headers.get("Content-Encoding","identity")
                raise error
            return Response(response.code, response.headers, data)
    except (OSError, urllib.error.URLError, TimeoutError):
        error=ReceiptBlocked("Portal HTTPS probe unavailable")
        error.transport=True
        raise error from None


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


def html_transform(expected_path, actual):
    """Finite signature hints only. Never normalize or print transformed HTML."""
    expected=expected_path.read_bytes()
    if not isinstance(actual,bytes) or len(actual)>65536 or len(expected)>65536:
        return "bounded-out"
    low=actual.lower()
    prior=expected.lower()
    for label,signatures in (
        ("analytics-beacon",(b"static.cloudflareinsights.com",b"data-cf-beacon")),
        ("rocket-loader",(b"rocket-loader",b"data-cfasync")),
        ("challenge-script",(b"/cdn-cgi/challenge-platform/",)),
        ("email-obfuscation",(b"__cf_email__",b"email-decode.min.js")),
        ("zaraz",(b"/cdn-cgi/zaraz/",)),
    ):
        if any(marker in low and marker not in prior for marker in signatures):
            return label
    if actual.rstrip(b"\r\n")==expected.rstrip(b"\r\n") and actual!=expected:
        return "trailing-newline"
    return "unclassified"


def prove_session(token, expected_subject, get=request):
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


MAX_RECEIPT_MANIFEST = 65536
TRANSIENT_AUTH_STATUS = (401, 404, 429, 503)


def verify_manifest(root, token, get, previous_digest=None):
    expected = (root / "release.json").read_bytes()
    if not 0 < len(expected) <= MAX_RECEIPT_MANIFEST:
        raise ReceiptBlocked("Candidate manifest size outside receipt budget")

    def report(reason, status="none", size="unknown"):
        print("PORTAL_AUTH_MANIFEST_BLOCKED reason="+reason+" status="+str(status)+
              " expected_bytes="+str(len(expected))+" actual_bytes="+str(size),flush=True)

    try:
        # A previous exact manifest may be larger than the candidate. A
        # bounded read permits classification, never acceptance of stale bytes.
        release = get(HOST, "/release.json", "GET", limit=MAX_RECEIPT_MANIFEST, token=token)
    except ReceiptBlocked as exc:
        status=getattr(exc,"http_status","none")
        transient=getattr(exc,"transport",False) or status in TRANSIENT_AUTH_STATUS
        report("transient-transport-or-denial" if transient else "body-limit",
               status,getattr(exc,"observed_bytes_at_least","unknown"))
        if transient:
            raise AuthReceiptTransient("Authenticated manifest temporarily unavailable") from None
        raise
    if release.status != 200:
        transient=release.status in TRANSIENT_AUTH_STATUS
        report("transient-denial" if transient else "status",release.status,len(release.body))
        if transient:
            raise AuthReceiptTransient("Authenticated manifest temporarily unavailable")
        raise ReceiptBlocked("Authenticated manifest status differs")
    try:
        require(release, 200)
    except ReceiptBlocked:
        report("cache",release.status,len(release.body))
        raise
    if release.body == expected:
        return
    if (isinstance(previous_digest,str) and re.fullmatch(r"[a-f0-9]{64}",previous_digest)
            and hashlib.sha256(release.body).hexdigest()==previous_digest):
        report("exact-predecessor",release.status,len(release.body))
        raise AuthReceiptTransient("Exact prior manifest still observed")
    report("digest",release.status,len(release.body))
    raise ReceiptBlocked("Authenticated portal release manifest differs")


def signed_in(manifest, root, token, expected_subject, get=request, *, previous_digest=None,
              previous_index_digest=None):
    prove_session(token, expected_subject, get)
    print("PORTAL_AUTH_PHASE manifest",flush=True)
    verify_manifest(root,token,get,previous_digest)
    paths = {"/": manifest["files"]["index.html"]}
    paths.update({path: manifest["files"][path[1:]] for path in asset_paths(manifest)})

    def verify_asset(item):
        path, digest = item
        name = "index.html" if path == "/" else path[1:]
        size = (root / name).stat().st_size
        if not 0 < size <= MAX_FILE:
            raise ReceiptBlocked("Unexpected asset probe size")
        kind = "index" if path=="/" else Path(name).suffix.lstrip(".")
        if kind not in {"index","js","css","glb","svg","png","webp","jpg","jpeg","woff2","ico"}:
            kind="other"
        opaque = hashlib.sha256(path.encode()).hexdigest()[:12]

        def report(reason,status="none",actual="unknown",encoding="identity",transform="not-inspected"):
            # Never include an asset path or raw response/body, session or token.
            if encoding not in ("identity","gzip","deflate","br","zstd"):
                encoding="other"
            print("PORTAL_AUTH_ASSET_BLOCKED kind="+kind+" path_id="+opaque+
                  " status="+str(status)+" expected_bytes="+str(size)+
                  " actual_bytes="+str(actual)+" encoding="+encoding+" reason="+reason+
                  " html_transform="+transform,flush=True)

        try:
            # Root HTML may be rewritten by an intermediary. Fetch at most
            # 64KiB for a bounded diagnostic; acceptance still requires the
            # exact original size and digest, not a normalized comparison.
            limit=max(size,65536) if kind=="index" else size
            data = get(HOST, path, "GET", limit=limit, token=token)
        except ReceiptBlocked as exc:
            status=getattr(exc,"http_status","none")
            actual=getattr(exc,"observed_bytes_at_least","unknown")
            encoding=getattr(exc,"encoding","identity")
            transient=getattr(exc,"transport",False) or status in (401,404,429,503)
            report("transient-transport-or-denial" if transient else "body-limit",
                   status,actual,encoding)
            if transient:
                raise AuthReceiptTransient("Authenticated asset temporarily unavailable") from None
            raise
        encoding=data.headers.get("Content-Encoding","identity").lower()
        if data.status!=200:
            transient=data.status in (401,404,429,503)
            report("transient-denial" if transient else "status",data.status,len(data.body),encoding)
            if transient:
                raise AuthReceiptTransient("Authenticated asset temporarily unavailable")
            raise ReceiptBlocked("Authenticated asset status differs")
        try:
            require(data,200)
        except ReceiptBlocked:
            report("cache",data.status,len(data.body),encoding)
            raise
        # Some edge implementations may omit or mislabel the fallback
        # media type. Only byte-exact candidate index HTML at a different
        # resource path is a recognised transient, never arbitrary short bytes.
        if (kind!="index" and len(data.body)<=65536 and data.body==(root/"index.html").read_bytes()
                and hashlib.sha256(data.body).hexdigest()!=digest):
            report("exact-index-fallback",data.status,len(data.body),encoding)
            raise AuthReceiptTransient("Static asset served exact portal document")
        # A new manifest and the prior exact root can converge at different
        # times. Only the prior index digest proven under the authenticated
        # predecessor receipt can authorize a bounded read retry. Never
        # accept old HTML, inferred HTML, or an arbitrary equal-size mismatch.
        actual_digest=hashlib.sha256(data.body).hexdigest()
        if (kind=="index" and actual_digest!=digest
                and isinstance(previous_index_digest,str)
                and re.fullmatch(r"[a-f0-9]{64}",previous_index_digest)
                and actual_digest==previous_index_digest):
            report("exact-predecessor-index",data.status,len(data.body),encoding)
            raise AuthReceiptTransient("Exact prior authenticated document still observed")
        if len(data.body)!=size:
            transform=html_transform(root/name,data.body) if kind=="index" else "not-inspected"
            report("size",data.status,len(data.body),encoding,transform)
            raise ReceiptBlocked("Authenticated portal asset size differs")
        if actual_digest!=digest:
            transform=html_transform(root/name,data.body) if kind=="index" else "not-inspected"
            report("digest",data.status,len(data.body),encoding,transform)
            raise ReceiptBlocked("Authenticated portal asset digest differs")

    print("PORTAL_AUTH_PHASE exact-assets",flush=True)
    # Collect bounded per-asset evidence from the whole matrix. If even one
    # actual byte/cache/status mismatch exists, do not classify it as a
    # transient merely because another request timed out.
    errors=[]
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures=[pool.submit(verify_asset,item) for item in paths.items()]
        for future in futures:
            try:future.result()
            except ReceiptBlocked as exc:errors.append(exc)
    if errors:
        hard=next((exc for exc in errors if not isinstance(exc,AuthReceiptTransient)),None)
        if hard is not None:
            raise hard
        raise AuthReceiptTransient("Authenticated asset matrix temporarily unavailable")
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
