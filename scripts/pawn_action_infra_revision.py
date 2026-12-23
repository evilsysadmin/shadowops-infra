"""Permit reviewed isolated Infra advancements during a normal Pawn release.

Unknown, shared, security or Pawn-specific runtime changes fail closed. Only
modified known independent paths and documentation changes are exempt.
"""
import json
import re
import subprocess
import sys

REPO = "evilsysadmin/shadowops-infra"
SHA = re.compile(r"[a-f0-9]{40}\Z")
DOC = re.compile(r"docs/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_.-]+\.md\Z")
ISOLATED = frozenset({
    ".github/workflows/oci-chronicles-ports.yml",
    ".github/workflows/oci-host-probe.yml",
    "tests/test_oci_inventory_workflow.py",
    ".github/workflows/football-pages-staging.yml",
    ".github/workflows/snooker-pages-release.yml",
    ".github/workflows/tactical-staging.yml",
    ".github/workflows/staradvs-pages-staging.yml",
    ".github/workflows/chronicles-api-staging.yml",
    ".github/workflows/chronicles-pages-release.yml",
    ".github/workflows/bridgesquad-staging.yml",
    ".github/workflows/bridgesquad-production-release.yml",
    "scripts/staradvs_infra_revision.py",
    "scripts/tactical_infra_revision.py",
    "tests/test_staradvs_infra_revision.py",
    "tests/test_tactical_infra_revision.py",
})


class RevisionError(ValueError):
    pass


def confirmed_safe(evidence, reviewed):
    if not isinstance(evidence, dict):
        return False
    base, merge = evidence.get("base_commit"), evidence.get("merge_base_commit")
    if not (evidence.get("status") == "ahead"
            and type(evidence.get("ahead_by")) is int and evidence["ahead_by"] > 0
            and type(evidence.get("behind_by")) is int and evidence["behind_by"] == 0
            and isinstance(base, dict) and base.get("sha") == reviewed
            and isinstance(merge, dict) and merge.get("sha") == reviewed):
        return False
    files = evidence.get("files")
    if not isinstance(files, list) or not 1 <= len(files) < 300:
        return False
    seen = set()
    for item in files:
        if not isinstance(item, dict):
            return False
        path, status = item.get("filename"), item.get("status")
        if not isinstance(path, str) or path in seen:
            return False
        seen.add(path)
        if path in ISOLATED and status == "modified" and "previous_filename" not in item:
            continue
        if not DOC.fullmatch(path) or status not in {"added", "modified", "removed", "renamed"}:
            return False
        if status == "renamed":
            old = item.get("previous_filename")
            if not isinstance(old, str) or not DOC.fullmatch(old):
                return False
        elif "previous_filename" in item:
            return False
    return True


def fence(reader, reviewed):
    if not isinstance(reviewed, str) or not SHA.fullmatch(reviewed):
        raise RevisionError("Invalid reviewed Infra revision")
    current = reader(f"repos/{REPO}/commits/main")
    current = current.get("sha") if isinstance(current, dict) else None
    if not isinstance(current, str) or not SHA.fullmatch(current):
        raise RevisionError("Invalid current Infra revision")
    if current == reviewed:
        return "exact"
    evidence = reader(f"repos/{REPO}/compare/{reviewed}...{current}?per_page=1")
    if not confirmed_safe(evidence, reviewed):
        raise RevisionError("Shared, Pawn-owned or unclassified Infra change")
    return "project-isolated"


def read_api(path):
    try:
        raw = subprocess.check_output(["gh", "api", path], timeout=30,
                                      stderr=subprocess.DEVNULL)
        if len(raw) > 4_000_000:
            raise RevisionError("Oversized Infra evidence")
        return json.loads(raw)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise RevisionError("Infra evidence unavailable") from None


def main():
    try:
        if len(sys.argv) != 2:
            raise RevisionError("Exact reviewed Infra SHA required")
        print("PAWN_ACTION_INFRA_REVISION_VERIFIED mode=" + fence(read_api, sys.argv[1]))
        return 0
    except RevisionError as exc:
        print("PAWN_ACTION_INFRA_REVISION_BLOCKED " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
