"""Advisory Tactical backend input observation against tracked release desire.

Uses the same immutable Git closure as the installed operator. No OCI,
registry, database, deployment, signature issuance or dispatch authority.
A tracked desire is not a live runtime receipt.
"""
import os
from pathlib import Path
import re
from types import SimpleNamespace

import a1_backend_source_lineage as lineage
import a1_registered_release_data as data
import project_release_admission as releases

REPO = "evilsysadmin/tactical-shadowops"
PREFIX = "/repos/" + REPO
ROOT = Path(__file__).resolve().parents[1]
LANE = "registered-tactical"


class Reader(releases.GithubEvidenceReader):
    def _allowed_route(self):
        return re.escape(PREFIX) + (
            r"(?:|/git/ref/heads/main|/git/commits/[a-f0-9]{40}"
            r"|/git/trees/[a-f0-9]{40}|/compare/[a-f0-9]{40}\.\.\.[a-f0-9]{40}\?per_page=1)"
        )


def observe(raw, call):
    """Report a bounded classification, never authority or an active receipt."""
    tx = data.decode(raw)
    if tx["lane"] != LANE:
        raise ValueError("unexpected-lane")
    repo = call("repos/" + REPO)
    if (repo.get("id") != 1470036027 or repo.get("full_name") != REPO
            or repo.get("default_branch") != "main" or repo.get("private") is not False):
        raise ValueError("unexpected-repository")

    def main():
        ref = call("repos/" + REPO + "/git/ref/heads/main")
        sha = ref.get("object", {}).get("sha")
        if (ref.get("ref") != "refs/heads/main" or ref["object"].get("type") != "commit"
                or not lineage.valid_sha(sha)):
            raise ValueError("unverified-main")
        return sha

    head = main()
    relation = lineage.classify(lineage.TACTICAL, tx["candidate"]["source_sha"], head, call)
    if main() != head:
        return "source-advanced"
    return {
        "exact-main": "desired-inputs-current",
        "backend-compatible-ancestor": "desired-inputs-equivalent",
        "backend-inputs-changed": "backend-change-observed",
    }[relation]


def main():
    # Report only fixed classifications; no raw provider response or token.
    state = "observation-unverified"
    try:
        path = ROOT / data.desired_path(LANE)
        reader = Reader(SimpleNamespace(repository=REPO),
                        os.environ.get("TACTICAL_SOURCE_READ_TOKEN", ""), private=True)
        state = observe(path.read_bytes(), lambda route: reader.get("/" + route))
    except (ValueError, KeyError, TypeError, AttributeError, OSError, releases.AdmissionError):
        pass
    line = ("REGISTERED_CANDIDATE_OBSERVATION lane=" + LANE + " state=" + state
            + " reference=tracked-desire deployment=not-verified mutation_authorized=false")
    print(line)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as out:
            out.write("### Registered backend candidate (advisory only)\n\n" + line + "\n\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
