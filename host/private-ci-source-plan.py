#!/usr/bin/env python3
"""Read-only operator plan for reviewed public-source main commits.

This is not a dispatcher, signed authorization, or required-check publisher.
Run only on the trusted operator workstation.
"""
import argparse
import json
import re
import subprocess
import sys

DESTINATION = "evilsysadmin/shadowops-ci"
SOURCES = {
    "evilsysadmin/chess-studio": {"recipe": "chess-frontend-v1", "cwd": "frontend"},
    "evilsysadmin/tactical-shadowops": {"recipe": "tactical-frontend-v1", "cwd": "."},
    "evilsysadmin/football-of-matthias": {"recipe": "football-frontend-v1", "cwd": "."},
}


def plan(repository, reviewed_sha, query):
    if repository not in SOURCES:
        raise ValueError("Source not admitted")
    if not isinstance(reviewed_sha, str) or not re.fullmatch(r"[a-f0-9]{40}", reviewed_sha):
        raise ValueError("Full reviewed commit SHA required")
    identity = query("user")
    if identity.get("login") != "evilsysadmin" or identity.get("type") != "User":
        raise ValueError("Wrong operator account")
    target = query("repos/" + DESTINATION)
    if (target.get("full_name") != DESTINATION or target.get("private") is not True
            or target.get("visibility") != "private" or target.get("archived") is not False
            or target.get("fork") is not False
            or target.get("owner", {}).get("login") != "evilsysadmin"
            or target.get("permissions", {}).get("admin") is not True):
        raise ValueError("Private executor not admitted")
    source = query("repos/" + repository)
    if (source.get("full_name") != repository or source.get("private") is not False
            or source.get("visibility") != "public" or source.get("archived") is not False
            or source.get("fork") is not False or source.get("default_branch") != "main"
            or source.get("owner", {}).get("login") != "evilsysadmin"
            or source.get("permissions", {}).get("admin") is not True):
        raise ValueError("Source repository not admitted")
    branch = query("repos/" + repository + "/branches/main")
    if branch.get("name") != "main" or branch.get("protected") is not True:
        raise ValueError("Main is not protected")
    if branch.get("commit", {}).get("sha") != reviewed_sha:
        raise ValueError("Reviewed SHA is not current main")
    # Protected is only a coarse indicator; do not claim the API boolean
    # proves all required review/check rules or excludes admin bypasses.
    return {"version": 1, "kind": "operator-plan-only", "source": repository,
            "sha": reviewed_sha, "branch": "main", "executor": DESTINATION,
            "recipe": SOURCES[repository]["recipe"], "cwd": SOURCES[repository]["cwd"],
            "runner_label": "shadowops-ci-canary", "dispatch": False,
            "required_check_equivalent": False}


def gh_query(endpoint):
    result = subprocess.run(["gh", "api", "--hostname", "github.com", endpoint],
                            capture_output=True, text=True, timeout=30, check=True)
    return json.loads(result.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", choices=SOURCES)
    parser.add_argument("reviewed_sha")
    args = parser.parse_args()
    try:
        print(json.dumps(plan(args.repository, args.reviewed_sha, gh_query), indent=2))
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError):
        print("Source admission refused; inspect reviewed SHA, account and repository protections.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
