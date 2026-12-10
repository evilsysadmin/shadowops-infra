"""Conservative trusted publisher revision fence: only docs-only advancement.

No exception for code, policy, workflow, tests, or other runtime inputs.
Compare exact immutable revisions; ambiguous, truncated or divergent evidence
fails closed. This is not a general permission to execute older Infra code.
"""
import json
import os
import re
import subprocess
import sys

REPO = "evilsysadmin/shadowops-infra"
SHA = re.compile(r"[a-f0-9]{40}\Z")
DOC = re.compile(r"docs/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_.-]+\.md\Z")

class RevisionBlocked(ValueError):
    pass

def sha(value):
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise RevisionBlocked("invalid revision")
    return value

def markdown(path):
    return isinstance(path, str) and DOC.fullmatch(path) is not None

def docs_only(evidence, old, new):
    if not isinstance(evidence, dict):
        return False
    base = evidence.get("base_commit")
    merge = evidence.get("merge_base_commit")
    files = evidence.get("files")
    ahead = evidence.get("ahead_by")
    if (evidence.get("status") != "ahead" or type(ahead) is not int or ahead < 1
            or type(evidence.get("behind_by")) is not int or evidence["behind_by"] != 0
            or not isinstance(base, dict) or base.get("sha") != old
            or not isinstance(merge, dict) or merge.get("sha") != old
            or not isinstance(files, list) or not 1 <= len(files) < 300):
        return False
    # GitHub compare exposes at most 300 changed files, on the first page.
    # Refuse the boundary instead of trusting a potentially incomplete list.
    for entry in files:
        if not isinstance(entry, dict) or not markdown(entry.get("filename")):
            return False
        status = entry.get("status")
        if status not in {"added", "removed", "modified", "renamed"}:
            return False
        if status == "renamed":
            if not markdown(entry.get("previous_filename")):
                return False
        elif "previous_filename" in entry:
            return False
    return True

def read_api(path):
    # Call only fixed repository paths with validated immutable SHAs.
    try:
        raw = subprocess.check_output(["gh", "api", path], timeout=30,
                                      stderr=subprocess.DEVNULL)
        if len(raw) > 4_000_000:
            raise RevisionBlocked("oversized revision evidence")
        return json.loads(raw)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise RevisionBlocked("revision evidence unavailable") from None

def head(reader):
    row = reader(f"repos/{REPO}/commits/main")
    return sha(row.get("sha") if isinstance(row, dict) else None)

def fence(reader, reviewed):
    reviewed = sha(reviewed)
    latest = head(reader)
    if latest == reviewed:
        return "exact"
    evidence = reader(f"repos/{REPO}/compare/{reviewed}...{latest}?per_page=1")
    if not docs_only(evidence, reviewed, latest):
        raise RevisionBlocked("Infra runtime or unclassified revision changed")
    if head(reader) != latest:
        raise RevisionBlocked("Infra advanced during revision check")
    return "docs-only"

def main():
    try:
        result = fence(read_api, os.environ.get("GITHUB_SHA"))
        print("TACTICAL_INFRA_REVISION_VERIFIED mode=" + result)
        return 0
    except RevisionBlocked as exc:
        print("TACTICAL_INFRA_REVISION_BLOCKED " + str(exc), file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
