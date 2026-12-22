"""Existing explicitly approved synthetic account; no registration or personal login."""
import base64
from http.cookies import SimpleCookie
import json
import re
import ssl
import time
import urllib.error
import urllib.request

from portal_staging_receipt import NoRedirect, Response, SUBJECT, TOKEN

ISSUER = "https://id-staging.shadowops.dpdns.org"
PORTAL = "https://staging.shadowops.dpdns.org"
SSO_COOKIE = "__Host-shadowops_sso_staging"
HANDLE = re.compile(r"[A-Za-z0-9_-]{47}\Z")


class SessionBlocked(ValueError):
    pass


def request(action, payload, *, handle=None):
    if (action not in ("login", "token", "logout")
            or (action == "login") != (handle is None)
            or (handle is not None and not HANDLE.fullmatch(handle))):
        raise SessionBlocked("Unexpected synthetic request")
    headers = {"Origin": PORTAL if action == "token" else ISSUER,
               "Content-Type": "application/json", "Accept": "application/json",
               "User-Agent": "ShadowOps-Portal-Synthetic-Receipt/1"}
    if handle is not None:
        headers["Cookie"] = SSO_COOKIE + "=" + handle
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), NoRedirect())
    req = urllib.request.Request(ISSUER + "/api/identity/" + action, method="POST",
                                 headers=headers, data=json.dumps(payload).encode())
    try:
        try:
            response = opener.open(req, timeout=12)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            data = response.read(8193)
            if len(data) > 8192:
                raise SessionBlocked("Unexpected Identity response size")
            return Response(response.code, response.headers, data)
    except (OSError, urllib.error.URLError, TimeoutError):
        raise SessionBlocked("Synthetic Identity request unavailable") from None


def require(response, status):
    if response.status != status or "no-store" not in response.headers.get("Cache-Control", "").lower():
        raise SessionBlocked("Synthetic Identity response not admitted")


def claims(token, *, now=time.time):
    if not isinstance(token, str) or not TOKEN.fullmatch(token) or len(token)>8192:
        raise SessionBlocked("Invalid application token")
    try:
        encoded = token.split(".")[1]
        value = json.loads(base64.urlsafe_b64decode(encoded + "="*(-len(encoded)%4)))
    except (ValueError, UnicodeError):
        raise SessionBlocked("Invalid application token claims") from None
    if (not isinstance(value, dict) or value.get("iss") != ISSUER
            or value.get("aud") != "universe-portal"
            or not isinstance(value.get("sub"), str) or not SUBJECT.fullmatch(value["sub"])
            or type(value.get("exp")) is not int or not now()+30 < value["exp"] <= now()+125):
        raise SessionBlocked("Synthetic application token is not fresh or scoped")
    # Only an HTTPS-issued token is accepted here; the live portal receipt
    # independently checks its Ed25519 signature, live freshness and subject.
    return value["sub"]


class Session:
    def __init__(self, *, call=request):
        self._call = call
        self._handle = None
        self._subject = None

    def login(self, username, password):
        if (self._handle is not None or not isinstance(username, str) or not username
                or len(username)>128 or not isinstance(password, str) or not 1<=len(password)<=1024):
            raise SessionBlocked("Explicit existing synthetic credentials required")
        response = self._call("login", {"username": username, "password": password})
        require(response, 204)
        cookie = SimpleCookie()
        cookie.load(response.headers.get("Set-Cookie", ""))
        if set(cookie) != {SSO_COOKIE}:
            raise SessionBlocked("Dedicated synthetic SSO cookie missing")
        item = cookie[SSO_COOKIE]
        if (not HANDLE.fullmatch(item.value) or item["domain"] or item["path"]!="/"
                or not item["secure"] or not item["httponly"] or item["samesite"].lower()!="lax"):
            raise SessionBlocked("Synthetic SSO cookie boundary differs")
        self._handle = item.value
        return self.issue()

    def issue(self):
        if self._handle is None:
            raise SessionBlocked("Synthetic SSO session absent")
        result = self._call("token", {}, handle=self._handle)
        require(result, 200)
        data = json.loads(result.body)
        if not isinstance(data, dict) or set(data)!={"token"}:
            raise SessionBlocked("Unexpected application token response")
        token = data["token"]
        subject = claims(token)
        if self._subject is not None and self._subject != subject:
            raise SessionBlocked("Synthetic subject changed")
        self._subject = subject
        return token, subject

    def logout(self):
        # Revoke only the opaque session created by this operator, not all
        # sessions of an account. No recovery, registration or role mutation.
        if self._handle is not None:
            result = self._call("logout", {}, handle=self._handle)
            require(result, 204)
            self._handle = None
            self._subject = None
