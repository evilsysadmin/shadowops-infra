#!/usr/bin/env python3
"""Read-only staging portal guest and owned Pages history inventory."""
import json
import os
import sys

import game_identity_exposure as exposure
import game_identity_pages_history as history

PORTAL = exposure.Game("universe-portal", "staging", "staging.shadowops.dpdns.org",
                       "shadowops-universe-staging")
CANONICAL_PATHS = ("/", "/index.html", "/release.json")


def audit(client, status=exposure.fetch_status, pages_guest=history.fetch_pages_guest):
    canonical = []
    for path in CANONICAL_PATHS:
        for method in exposure.METHODS:
            try:
                code = status("https://" + PORTAL.hostname + path, method)
            except Exception:
                code = 0
            if type(code) is not int:
                code = 0
            canonical.append({"path": path, "method": method, "status": code,
                              "finding": exposure.classify(code, "canonical")})
    aliases = history.assess_one(client, PORTAL, pages_guest)
    findings = {row["finding"] for row in canonical}
    alias_state = aliases["state"]
    if "anonymous_content_review" in findings or alias_state == "REVIEW_ANONYMOUS_200":
        state = "REVIEW_ANONYMOUS_200"
    elif findings != {"guest_denied"} or alias_state != "GUEST_DENIAL_OBSERVED":
        state = "NOT_FULLY_VERIFIED"
    else:
        state = "GUEST_DENIAL_OBSERVED"
    # The shared history reader emits aggregate counts only. Never return
    # historical hostnames, raw response bodies, or credentials.
    return {"state": state, "canonical": canonical, "aliases": aliases,
            "note": "Read-only guest observations, not authenticated Identity proof"}


def main(argv):
    if argv != ["audit"]:
        return 64
    try:
        report = audit(history.CloudflareClient(os.environ))
    except Exception:
        print("PORTAL_IDENTITY_AUDIT_UNAVAILABLE", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return {"REVIEW_ANONYMOUS_200": 1, "NOT_FULLY_VERIFIED": 2,
            "GUEST_DENIAL_OBSERVED": 0}[report["state"]]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
