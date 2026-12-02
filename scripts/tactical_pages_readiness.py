#!/usr/bin/env python3
"""Read-only Cloudflare Pages/DNS inventory for isolated Tactical staging.

No Cloudflare mutations, no source deployment, and no claim of Identity gating.
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping

API = "https://api.cloudflare.com/client/v4"
ACCOUNT_PATTERN = re.compile(r"[a-fA-F0-9]{32}\Z")
PROJECT = "tactical-staging"
HOST = "staging.tactical.shadowops.dpdns.org"
ZONE = "shadowops.dpdns.org"
ALIAS_PATTERN = re.compile(r"tactical-staging(?:-[a-z0-9]+)?\.pages\.dev\Z")
BAD_STATUSES = {"blocked", "deactivated", "error"}


from project_pages_inventory import CloudflareClient, InventoryError, inspect as inspect_project


def inspect(client) -> dict[str, str]:
    return inspect_project(client, project_name=PROJECT, hostname=HOST)


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in {"plan", "inspect"}:
        print("Usage: tactical_pages_readiness.py plan|inspect", file=sys.stderr)
        return 2
    if sys.argv[1] == "plan":
        print("TACTICAL_STAGING_PLAN read-only=true host=" + HOST
              + " project=" + PROJECT + " identity_gate=not-verified")
        return 0
    try:
        result = inspect(CloudflareClient(os.environ))
    except InventoryError as exc:
        print("TACTICAL_STAGING_INVENTORY_BLOCKED: " + str(exc), file=sys.stderr)
        return 1
    print("TACTICAL_STAGING_INVENTORY " + " ".join(
        key + "=" + value for key, value in result.items()
    ))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
