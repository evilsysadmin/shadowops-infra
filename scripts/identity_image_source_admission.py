#!/usr/bin/env python3
"""Read-only proof of the staging image's exact protected-main inputs."""
import json
import os
import re
import subprocess
import sys

REPO = "evilsysadmin/shadowops-infra"
SHA = re.compile(r"[0-9a-f]{40}\Z")
INPUTS = (
    ("services", "identity"),
    (".github", "workflows", "identity-service.yml"),
    ("scripts", "identity_image_source_admission.py"),
)


class Blocked(ValueError):
    pass


def oid(value):
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise Blocked("Invalid immutable Git object")
    return value


def api(path):
    data = subprocess.check_output(["gh", "api", "repos/" + REPO + path],
                                   stderr=subprocess.DEVNULL, timeout=30)
    if len(data) > 4_000_000:
        raise Blocked("GitHub evidence too large")
    result = json.loads(data)
    if not isinstance(result, dict):
        raise Blocked("Malformed GitHub evidence")
    return result


def current_main(get):
    ref = get("/git/ref/heads/main")
    if ref.get("ref") != "refs/heads/main" or ref["object"].get("type") != "commit":
        raise Blocked("Protected main unavailable")
    return oid(ref["object"].get("sha"))


def exact_inputs(get, commit):
    data = get("/git/commits/" + oid(commit))
    if data.get("sha") != commit:
        raise Blocked("Git commit differs")
    root = oid(data["tree"].get("sha"))
    cache = {}

    def entry(tree, name, kind):
        if tree not in cache:
            obj = get("/git/trees/" + tree)
            if (obj.get("sha") != tree or obj.get("truncated") is not False
                    or not isinstance(obj.get("tree"), list)):
                raise Blocked("Incomplete Git tree")
            cache[tree] = obj["tree"]
        matches = [row for row in cache[tree] if isinstance(row, dict)
                   and row.get("path") == name]
        mode = "040000" if kind == "tree" else "100644"
        if len(matches) != 1 or matches[0].get("type") != kind or matches[0].get("mode") != mode:
            raise Blocked("Missing or unexpected image input")
        return oid(matches[0].get("sha"))

    result = []
    for path in INPUTS:
        tree = root
        for index, name in enumerate(path):
            kind = "tree" if index < len(path) - 1 or path[0] == "services" else "blob"
            tree = entry(tree, name, kind)
        result.append(tree)
    return tuple(result)


def admit(get, candidate):
    candidate = oid(candidate)
    for _ in range(3):
        current = current_main(get)
        if candidate == current:
            return "exact-main"
        ancestry = get("/compare/" + candidate + "..." + current + "?per_page=1")
        if (ancestry.get("status") != "ahead" or type(ancestry.get("behind_by")) is not int
                or ancestry["behind_by"] != 0 or type(ancestry.get("ahead_by")) is not int
                or ancestry["ahead_by"] <= 0
                or ancestry.get("merge_base_commit", {}).get("sha") != candidate):
            raise Blocked("Candidate is not a proven protected-main ancestor")
        same = exact_inputs(get, candidate) == exact_inputs(get, current)
        if current_main(get) == current:
            return "identical-identity-inputs" if same else "superseded-identity-inputs"
    raise Blocked("Protected main kept moving during admission")


def main():
    try:
        # The checked-out source and workflow are still exact GITHUB_SHA; this
        # only permits unrelated main changes, never a foreign ref or image.
        if (os.environ.get("GITHUB_REPOSITORY") != REPO
                or os.environ.get("GITHUB_REF") != "refs/heads/main"):
            raise Blocked("Protected main required")
        print(admit(api, os.environ.get("GITHUB_SHA", "")))
        return 0
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print("IDENTITY_IMAGE_SOURCE_ADMISSION_BLOCKED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
