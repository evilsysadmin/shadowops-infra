"""Read-only admission of a single fresh-run recovery after an Infra fence.

The caller is the serialized, protected publisher's failed pre-binding job.
No provider credentials, release writes, or arbitrary dispatch targets.
"""
import os
import sys

import pawn_action_infra_revision as revision
from pawn_action_source_admission import AdmissionError, GithubReader, SHA, admit


def plan(read_infra, source, *, reviewed, source_sha):
    if not SHA.fullmatch(reviewed) or not SHA.fullmatch(source_sha):
        raise AdmissionError("Exact source and Infra revisions required")
    current = read_infra("repos/" + revision.REPO + "/commits/main").get("sha", "")
    if not isinstance(current, str) or not SHA.fullmatch(current):
        raise AdmissionError("Current reviewed Infra main unavailable")
    if current == reviewed:
        return None  # The same failing publisher would just repeat the failure.
    evidence = read_infra("repos/" + revision.REPO + f"/compare/{reviewed}...{current}?per_page=1")
    if not (isinstance(evidence, dict) and evidence.get("status") == "ahead"
            and type(evidence.get("ahead_by")) is int and evidence["ahead_by"] > 0
            and type(evidence.get("behind_by")) is int and evidence["behind_by"] == 0
            and evidence.get("base_commit", {}).get("sha") == reviewed
            and evidence.get("merge_base_commit", {}).get("sha") == reviewed):
        raise AdmissionError("Infra recovery revision is not a strict main descendant")
    # Keep the original admitted source, even if newer game commits arrived.
    admit(source, source_sha, allow_ancestor=True)
    if read_infra("repos/" + revision.REPO + "/commits/main").get("sha") != current:
        raise AdmissionError("Infra main changed during recovery admission")
    return current


def main():
    try:
        if (os.environ.get("GITHUB_REPOSITORY") != revision.REPO
                or os.environ.get("GITHUB_REF") != "refs/heads/main"
                or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
                or os.environ.get("GITHUB_JOB") != "recover-prebinding"
                or os.environ.get("GITHUB_RUN_ATTEMPT") != "1"):
            raise AdmissionError("Unexpected recovery context")
        current = plan(revision.read_api, GithubReader(os.environ.get("SOURCE_READ_TOKEN", "")),
                       reviewed=os.environ.get("GITHUB_SHA", ""),
                       source_sha=os.environ.get("SOURCE_SHA", ""))
        print(current or "noop")
        return 0
    except Exception:
        print("PAWN_ACTION_PREBIND_RECOVERY_BLOCKED: recovery admission unavailable or changed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
