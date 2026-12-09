#!/usr/bin/env python3
"""Read-only public evidence for a future Chronicles production IdP cutover.

This is NOT an activation gate: no credentials, token exchange, account linking
or deployment. Never use public readiness as authorization to change issuers.
"""
from __future__ import annotations

import base64
import json
import re
import sys
import urllib.error
import urllib.request
from html.parser import HTMLParser

ISSUER = "https://id.shadowops.dpdns.org"
RETURN = "https://chronicles.shadowops.dpdns.org/?shadowops=central"
ROUTES = {"ready": "/readyz", "jwks": "/api/identity/jwks",
          "login": "/login?app=chronicles"}
LIMIT = 65536


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def read_public(path):
    if path not in ROUTES.values():
        raise ValueError("unexpected fixed probe path")
    url = ISSUER + path
    req = urllib.request.Request(url, method="GET", headers={
        "Accept": "application/json, text/html",
        "User-Agent": "ChroniclesCentralIdentityReadiness/1",
    })
    try:
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=8) as response:
            if response.geturl() != url:
                return "redirect", {}, b""
            return response.status, dict(response.headers), response.read(LIMIT + 1)
    except urllib.error.HTTPError as exc:
        return exc.code, {}, b""
    except (urllib.error.URLError, TimeoutError, OSError):
        return "transport", {}, b""


def valid_jwks(body):
    try:
        data = json.loads(body)
        keys = data.get("keys") if isinstance(data, dict) else None
        if not isinstance(keys, list) or not 1 <= len(keys) <= 32:
            return False
        kids = set()
        for key in keys:
            if not isinstance(key, dict) or "d" in key:
                return False
            kid, x = key.get("kid"), key.get("x")
            if (key.get("kty") != "OKP" or key.get("crv") != "Ed25519"
                    or key.get("alg") != "EdDSA" or key.get("use") != "sig"
                    or not isinstance(kid, str) or not 1 <= len(kid) <= 128
                    or kid in kids or not isinstance(x, str)
                    or not re.fullmatch(r"[A-Za-z0-9_-]{43}", x)):
                return False
            raw = base64.urlsafe_b64decode(x + "=")
            if len(raw) != 32 or base64.urlsafe_b64encode(raw).decode().rstrip("=") != x:
                return False
            kids.add(kid)
        return True
    except (ValueError, TypeError):
        return False


class LoginParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.returns = []

    def handle_starttag(self, tag, attrs):
        if tag == "body":
            self.returns.append(dict(attrs).get("data-return-url"))


def valid_login(body, headers):
    try:
        parser = LoginParser()
        parser.feed(body.decode("utf-8"))
        parser.close()
    except (ValueError, UnicodeError):
        return False
    csp = headers.get("content-security-policy", "")
    return (parser.returns == [RETURN] and "default-src 'none'" in csp
            and "form-action 'self'" in csp)


def inspect(reader=read_public):
    result = {}
    for name, path in ROUTES.items():
        status, headers, body = reader(path)
        if status != 200:
            result[name] = (f"http-{status}" if type(status) is int and 100 <= status <= 599
                            else "transport" if status == "transport" else "unexpected")
            continue
        headers = {k.lower(): v for k, v in headers.items()}
        content_type = "text/html" if name == "login" else "application/json"
        if (len(body) > LIMIT or "set-cookie" in headers
                or headers.get("content-type", "").split(";")[0].strip().lower() != content_type):
            result[name] = "invalid-response"
        elif name == "jwks" and not valid_jwks(body):
            result[name] = "invalid-jwks"
        elif name == "login" and not valid_login(body, headers):
            result[name] = "invalid-login-contract"
        elif name == "ready":
            try:
                payload = json.loads(body)
                result[name] = "present" if isinstance(payload, dict) else "invalid-response"
            except (ValueError, TypeError):
                result[name] = "invalid-response"
        else:
            result[name] = "present"
    result["public_surface"] = "present" if all(v == "present" for v in result.values()) else "not-ready"
    result["account_mapping"] = "not-verified"
    result["token_freshness"] = "not-verified"
    result["cutover"] = "not-authorized"
    return result


if __name__ == "__main__":
    evidence = inspect()
    print("CHRONICLES_CENTRAL_IDENTITY " + " ".join(f"{k}={v}" for k, v in evidence.items()))
    sys.exit(0 if evidence["public_surface"] == "present" else 1)
