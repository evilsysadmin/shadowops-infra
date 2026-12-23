#!/usr/bin/env python3
"""Create only dedicated Tactical Pages project and fail-closed policy, never DNS/deploy."""
from __future__ import annotations

import os
import sys

import project_pages_provision as shared

import tactical_pages_readiness as readiness

class ProvisionError(ValueError):
    pass


safe_provider_code = shared.safe_provider_code


class Client(readiness.CloudflareClient):
    def write(self, method, path, value):
        if method not in {"POST", "PATCH"} or not path.startswith("/") or ".." in path:
            raise ProvisionError("Unsafe Cloudflare write")
        return shared.write_authorized(api=readiness.API, token=self._token,
                                       method=method, path=path, value=value,
                                       error=ProvisionError)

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
