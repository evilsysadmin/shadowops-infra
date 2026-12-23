#!/usr/bin/env python3
"""Read-only public Identity prerequisites for portal cutover, not login proof."""
from html.parser import HTMLParser
import json
import re
import sys

import project_staging_protection as protection

ISSUER = "https://id-staging.shadowops.dpdns.org"
AUDIENCE = "universe-portal"
CALLBACK = "https://staging.shadowops.dpdns.org/?shadowops=central"
SHA = re.compile(r"[a-f0-9]{40}\Z")


class IdentityNotReady(ValueError):
    pass


class LoginPage(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.bodies = []

    def handle_starttag(self, tag, attrs):
        if tag == "body":
            self.bodies.append([value for key, value in attrs if key == "data-return-url"])


def body(read, path):
    status, contents = read(ISSUER + path, body=True)
    if status != 200 or not isinstance(contents, bytes) or len(contents) > 65536:
        raise IdentityNotReady("Expected public Identity response")
    return contents


def release(read, expected):
    value = json.loads(body(read, "/api/identity/release"))
    if value != {"environment": "staging", "service": "shadowops-identity", "source_sha": expected}:
        raise IdentityNotReady("Live Identity source revision differs")


def ready(expected_sha, *, read=protection.read_public):
    if not isinstance(expected_sha, str) or not SHA.fullmatch(expected_sha):
        raise IdentityNotReady("Exact signed Identity source revision required")
    release(read, expected_sha)
    parser = LoginPage()
    parser.feed(body(read, "/login?app=" + AUDIENCE).decode("utf-8"))
    parser.close()
    if parser.bodies != [[CALLBACK]]:
        raise IdentityNotReady("Portal callback not active or differs")
    jwks = body(read, "/api/identity/jwks")
    value = json.loads(jwks)
    keys = value.get("keys") if isinstance(value, dict) else None
    if (len(jwks) > 32768 or not isinstance(keys, list) or not 1 <= len(keys) <= 20
            or any(not isinstance(key, dict) or "d" in key for key in keys)
            or not any(key.get("kty") == "OKP" and key.get("crv") == "Ed25519"
                       and key.get("use") == "sig" and isinstance(key.get("kid"), str)
                       and 0 < len(key["kid"]) <= 128 and isinstance(key.get("x"), str)
                       and re.fullmatch(r"[A-Za-z0-9_-]{43}", key["x"])
                       for key in keys)):
        raise IdentityNotReady("Public Identity signing keys not ready")
    release(read, expected_sha)
    return {"source_sha": expected_sha, "audience": AUDIENCE, "callback": "verified",
            "public_keys": "verified", "authenticated_session": "not-tested",
            "publication_authorized": False}


def main(args):
    if len(args) != 1:
        return 64
    try:
        print("PORTAL_IDENTITY_PUBLIC_READY " + json.dumps(ready(args[0]), sort_keys=True))
        return 0
    except Exception:
        print("PORTAL_IDENTITY_PUBLIC_BLOCKED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
