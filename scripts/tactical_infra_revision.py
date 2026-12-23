"""Trusted Tactical publisher revision fence with reviewed project isolation.

Only markdown and exact reviewed independent files can advance independently.
All shared inputs, Tactical files, unknown paths and ambiguous evidence still
fail closed. This is not a general permission to execute older Infra code.
"""
import json
import os
import re
import subprocess
import sys

REPO = "evilsysadmin/shadowops-infra"
SHA = re.compile(r"[a-f0-9]{40}\Z")
DOC = re.compile(r"docs/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_.-]+\.md\Z")

# These existing files are scoped to the Pawn Action publisher and are not
# imported or executed by Tactical's packaging, admission or deployment.
# No wildcard exemptions: a new file, rename, shared dependency or policy
# change requires the latest Infra checkout and separate scope review.
ISOLATED_PAWN_FILES = frozenset({
    ".github/workflows/pawn-action-private-release.yml",
    "scripts/pawn_action_first_cutover.py",
    "tests/pawn_action_browser_auth.test.mjs",
    "tests/pawn_action_private_delivery.test.mjs",
    "tests/test_pawn_action_first_cutover.py",
    "workers/pawn-action-staging/browser-auth.mjs",
    "workers/pawn-action-staging/private-delivery.mjs",
})

# The registered-domain holding/onboarding operator is not called by the
# Tactical publisher. Keep this inventory exact; shared onboarding and release
# modules remain fenced and require a fresh reviewed run when changed.
ISOLATED_HOLDING_FILES = frozenset({
    ".github/workflows/project-onboarding.yml",
    "scripts/project_registered_holding.py",
    "tests/test_project_registered_holding.py",
})

class RevisionBlocked(ValueError):
    pass

class FreshRunRequired(RevisionBlocked):
    def __init__(self, reviewed, observed):
        super().__init__("Infra runtime or unclassified revision changed")
        self.reviewed = reviewed
        self.observed = observed

def sha(value):
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise RevisionBlocked("invalid revision")
    return value

def markdown(path):
    return isinstance(path, str) and DOC.fullmatch(path) is not None

def confirmed_fast_forward(evidence, old):
    if not isinstance(evidence, dict):
        return False
    base = evidence.get("base_commit")
    merge = evidence.get("merge_base_commit")
    ahead = evidence.get("ahead_by")
    return (evidence.get("status") == "ahead" and type(ahead) is int and ahead > 0
            and type(evidence.get("behind_by")) is int and evidence["behind_by"] == 0
            and isinstance(base, dict) and base.get("sha") == old
            and isinstance(merge, dict) and merge.get("sha") == old)


def classify_advancement(evidence, old, new):
    if not confirmed_fast_forward(evidence, old):
        return False
    files = evidence.get("files")
    if not isinstance(files, list) or not 1 <= len(files) < 300:
        return False
    # GitHub compare exposes at most 300 changed files, on the first page.
    # Refuse the boundary instead of trusting a potentially incomplete list.
    seen = set()
    isolated = False
    for entry in files:
        if not isinstance(entry, dict):
            return False
        path = entry.get("filename")
        status = entry.get("status")
        if not isinstance(path, str) or path in seen:
            return False
        seen.add(path)
        if path in ISOLATED_PAWN_FILES or path in ISOLATED_HOLDING_FILES:
            # Only modifications to reviewed existing paths are exempt.
            if status != "modified" or "previous_filename" in entry:
                return False
            isolated = True
            continue
        if not markdown(path) or status not in {"added", "removed", "modified", "renamed"}:
            return False
        if status == "renamed":
            if not markdown(entry.get("previous_filename")):
                return False
        elif "previous_filename" in entry:
            return False
    return "project-isolated" if isolated else "docs-only"

def docs_only(evidence, old, new):
    # Preserve the existing strict predicate for any external tests/callers.
    return classify_advancement(evidence, old, new) == "docs-only"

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
    mode = classify_advancement(evidence, reviewed, latest)
    if not mode:
        if confirmed_fast_forward(evidence, reviewed) and head(reader) == latest:
            raise FreshRunRequired(reviewed, latest)
        raise RevisionBlocked("Infra runtime or unclassified revision changed")
    if head(reader) != latest:
        raise RevisionBlocked("Infra advanced during revision check")
    return mode

def main():
    try:
        result = fence(read_api, os.environ.get("GITHUB_SHA"))
        print("TACTICAL_INFRA_REVISION_VERIFIED mode=" + result)
        return 0
    except RevisionBlocked as exc:
        print("TACTICAL_INFRA_REVISION_BLOCKED " + str(exc), file=sys.stderr)
        if isinstance(exc, FreshRunRequired):
            print("TACTICAL_INFRA_FRESH_RUN_REQUIRED"
                  + " reviewed=" + exc.reviewed + " observed_main=" + exc.observed,
                  file=sys.stderr)
            # Job outputs are consumed only from the pre-write named fence.
            # The failure exit still prevents the old publisher from writing.
            output = os.environ.get("GITHUB_OUTPUT")
            if output and os.environ.get("TACTICAL_RECOVERY_OUTPUT") == "1":
                with open(output, "a", encoding="utf-8") as stream:
                    stream.write("fresh_infra_sha=" + exc.observed + "\n")
        return 1

if __name__ == "__main__":
    sys.exit(main())
