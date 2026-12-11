#!/usr/bin/env python3
"""Create only dedicated Tactical Pages project and fail-closed policy, never DNS/deploy."""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

import project_pages_provision as shared

import tactical_pages_readiness as readiness

class ProvisionError(ValueError):
    pass


def safe_provider_code(raw):
    """Return only one bounded numeric Cloudflare API code; never the response text."""
    if not isinstance(raw, bytes) or len(raw) > 8192:
        return None
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError):
        return None
    if not isinstance(value, dict) or not isinstance(value.get("errors"), list):
        return None
    codes = [row.get("code") for row in value["errors"]
             if isinstance(row, dict) and type(row.get("code")) is int
             and 0 < row["code"] <= 999999999]
    return str(codes[0]) if len(codes) == 1 else None


class Client(readiness.CloudflareClient):
    def write(self, method, path, value):
        if method not in {"POST", "PATCH"} or not path.startswith("/") or ".." in path:
            raise ProvisionError("Unsafe Cloudflare write")
        req = urllib.request.Request(
            readiness.API + path,
            method=method,
            data=json.dumps(value).encode("utf-8"),
            headers={"Authorization": "Bearer " + self._token,
                     "Accept": "application/json", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as response:
                status, raw = response.status, response.read(2_000_001)
        except urllib.error.HTTPError as exc:
            status, raw = exc.code, exc.read(2_000_001)
        except urllib.error.URLError:
            raise ProvisionError("Cloudflare unavailable") from None
        if status not in (200, 201) or len(raw) > 2_000_000:
            code = safe_provider_code(raw)
            # Only the numerical HTTP status and provider code are admissible
            # outside this module. Never propagate provider message/pointer.
            raise ProvisionError("Cloudflare write rejected (HTTP " + str(status) + ")"
                                 + (" API " + code if code is not None else ""))
        try:
            result = json.loads(raw)
        except (ValueError, UnicodeError):
            raise ProvisionError("Cloudflare returned invalid JSON") from None
        if not isinstance(result, dict) or result.get("success") is not True:
            raise ProvisionError("Cloudflare rejected Pages mutation")
        return result.get("result")

def ensure(client):
    return shared.ensure(client, project_name=readiness.PROJECT,
                         inspect=readiness.inspect, error=ProvisionError)

def main():
    if sys.argv[1:] != ["project"]:
        print("Usage: tactical_pages_provision.py project", file=sys.stderr)
        return 2
    try:
        result = ensure(Client(os.environ))
    except (readiness.InventoryError, ProvisionError) as exc:
        print("TACTICAL_PAGES_PROVISION_BLOCKED " + str(exc), file=sys.stderr)
        return 1
    print("TACTICAL_PAGES_PRIVATE_PROJECT " + " ".join(f"{k}={v}" for k, v in result.items()))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
