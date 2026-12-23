#!/usr/bin/env python3
"""Discover eligible private staging release sources; no credentials or provider calls."""
import json
import sys
import project_onboarding as onboarding

MAX_PROJECTS = 25


def matrix(root=onboarding.ROOT):
    descriptors = onboarding.catalog(root)
    registered = onboarding.release_catalog(root)
    rows = []
    for name, descriptor in sorted(descriptors.items()):
        if descriptor["source"]["access"] != "private" or name not in registered:
            continue
        policy, required = registered[name]
        if (not required or policy.repository != "evilsysadmin/" + name
                or not onboarding.matches(onboarding.SLUG, name)
                or not policy.require_head_repository or not policy.require_artifact_run):
            raise onboarding.OnboardingError("Unexpected private source policy")
        rows.append({"project": name, "repository": name})
    if len(rows) > MAX_PROJECTS:
        raise onboarding.OnboardingError("Private source matrix exceeds bound")
    return {"include": rows}


def main():
    try:
        print(json.dumps(matrix(), separators=(",", ":"), sort_keys=True))
    except onboarding.OnboardingError as exc:
        print("SOURCE_READ_MATRIX_BLOCKED: " + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
