#!/usr/bin/env python3
"""Read-only Cloudflare Pages/DNS inventory for isolated Snooker staging.

No Cloudflare mutations, no source deployment, and no claim of Identity gating.
"""
from __future__ import annotations

import os
import re
import sys

from project_pages_inventory import (
    API, ACCOUNT_PATTERN, ZONE, BAD_STATUSES, CloudflareClient, InventoryError,
    inspect as inspect_project,
)

PROJECT = "snooker-staging"
HOST = "staging.snooker.shadowops.dpdns.org"
ALIAS_PATTERN = re.compile(r"snooker-staging(?:-[a-z0-9]+)?\.pages\.dev\Z")


def inspect(client) -> dict[str, str]:
    """Classify only resources under the exact Snooker identity; fail on foreign assets."""
    return inspect_project(client, project_name=PROJECT, hostname=HOST)


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in {"plan", "inspect"}:
        print("Usage: snooker_pages_readiness.py plan|inspect", file=sys.stderr)
        return 2
    if sys.argv[1] == "plan":
        print("SNOOKER_STAGING_PLAN read-only=true host=" + HOST
              + " project=" + PROJECT + " identity_gate=not-verified")
        return 0
    try:
        result = inspect(CloudflareClient(os.environ))
    except InventoryError as exc:
        print("SNOOKER_STAGING_INVENTORY_BLOCKED: " + str(exc), file=sys.stderr)
        return 1
    print("SNOOKER_STAGING_INVENTORY " + " ".join(
        key + "=" + value for key, value in result.items()
    ))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
