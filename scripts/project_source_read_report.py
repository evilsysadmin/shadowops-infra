#!/usr/bin/env python3
"""Consolidate same-run private source proofs; never authorize deployment."""
import argparse
import json
import os
from pathlib import Path
import re
import sys

import project_onboarding as onboarding
import project_release_admission as releases
import project_source_read_matrix as matrix

MAX_RECEIPT_BYTES = 16384


def read_receipt(path, name, policy):
    if path.is_symlink() or path.parent.is_symlink() or not path.is_file():
        raise ValueError("Missing or unsafe receipt")
    with path.open("rb") as stream:
        raw = stream.read(MAX_RECEIPT_BYTES + 1)
    if len(raw) > MAX_RECEIPT_BYTES:
        raise ValueError("Receipt exceeds bound")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate receipt field")
            result[key] = value
        return result
    receipt = json.loads(raw, object_pairs_hook=unique)
    if (not isinstance(receipt, dict)
            or set(receipt) != {"project", "admission", "archive", "deployment", "proof"}
            or receipt["project"] != name or receipt["admission"] != "metadata-only"
            or receipt["archive"] != "not-verified" or receipt["deployment"] != "not-verified"):
        raise ValueError("Unexpected receipt contract")
    proof = receipt["proof"]
    if not isinstance(proof, dict) or set(proof) != {
            "source_sha", "run_id", "artifact_id", "artifact_digest", "artifact_name"}:
        raise ValueError("Unexpected proof contract")
    sha, digest = proof["source_sha"], proof["artifact_digest"]
    if (not isinstance(sha, str) or not releases.SHA.fullmatch(sha)
            or not isinstance(digest, str) or not releases.DIGEST.fullmatch(digest)
            or proof["artifact_name"] != policy.artifact_prefix + sha
            or any(type(proof[k]) is not int or proof[k] <= 0 for k in ("run_id", "artifact_id"))):
        raise ValueError("Invalid source proof")
    return proof


def consolidate(directory, *, run_id, attempt, infra_sha, root=onboarding.ROOT):
    if (not isinstance(run_id, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", run_id)
            or not isinstance(attempt, str) or not re.fullmatch(r"[1-9][0-9]{0,9}", attempt)
            or not isinstance(infra_sha, str) or not releases.SHA.fullmatch(infra_sha)):
        raise onboarding.OnboardingError("Invalid Infra execution identity")
    directory = Path(directory)
    if directory.is_symlink():
        raise onboarding.OnboardingError("Unsafe receipt directory")
    registered = onboarding.release_catalog(root)
    rows = []
    for item in matrix.matrix(root)["include"]:
        name = item["project"]
        policy, _ = registered[name]
        receipt = directory / f"source-read-proof-{name}-{run_id}-{attempt}" / "source-proof.json"
        row = {"project": name, "repository": policy.repository,
               "status": "blocked", "publish_authorized": False}
        try:
            if not receipt.exists() and not receipt.is_symlink():
                row["reason"] = "source-proof-missing"
            else:
                row.update(status="metadata-observed", proof=read_receipt(receipt, name, policy))
        except (OSError, ValueError, UnicodeError):
            row.update(status="blocked", reason="source-proof-invalid")
        rows.append(row)
    return {"schema_version": 1, "mode": "metadata-only", "infra_sha": infra_sha,
            "infra_run_id": run_id, "infra_run_attempt": attempt, "projects": rows,
            "archive": "not-verified", "deployment": "not-verified",
            "publish_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        report = consolidate(args.directory, run_id=os.environ.get("GITHUB_RUN_ID", ""),
                             attempt=os.environ.get("GITHUB_RUN_ATTEMPT", ""),
                             infra_sha=os.environ.get("GITHUB_SHA", ""))
        print(json.dumps(report, indent=2, sort_keys=True))
        return 1 if any(row["status"] == "blocked" for row in report["projects"]) else 0
    except onboarding.OnboardingError as exc:
        print("SOURCE_READ_REPORT_BLOCKED: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
