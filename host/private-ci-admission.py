#!/usr/bin/env python3
"""Read-only admission on the trusted operator workstation, never in the guest."""
import argparse
import json
import subprocess
import sys

DESTINATIONS = {
    "nullforgeops/gapforge": "gapforge-ci-canary",
    "evilsysadmin/shadowops-ci": "shadowops-ci-canary",
}


def admit(repository, query):
    if repository not in DESTINATIONS:
        raise ValueError("Unadmitted registration destination")
    owner = repository.split("/")[0]
    # Require the intended authenticated account, not an accidental other account.
    identity = query("user")
    if identity.get("login") != owner or identity.get("type") != "User":
        raise ValueError("Select the intended GitHub account first")
    meta = query("repos/" + repository)
    if (meta.get("full_name") != repository or meta.get("private") is not True
            or meta.get("visibility") != "private" or meta.get("archived") is not False
            or meta.get("fork") is not False
            or meta.get("owner", {}).get("login") != owner
            or meta.get("permissions", {}).get("admin") is not True):
        raise ValueError("Repository is not an admitted private admin destination")
    return {"repository": repository, "label": DESTINATIONS[repository],
            "registration_url": "https://github.com/" + repository + "/settings/actions/runners/new"}


def gh_query(endpoint):
    result = subprocess.run(
        ["gh", "api", "--hostname", "github.com", endpoint],
        check=True, capture_output=True, text=True, timeout=30
    )
    return json.loads(result.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", choices=DESTINATIONS)
    args = parser.parse_args()
    try:
        print(json.dumps(admit(args.repository, gh_query), indent=2))
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError):
        print("Private CI admission failed; inspect account, repository visibility and permissions.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
