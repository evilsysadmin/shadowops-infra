#!/usr/bin/env python3
"""Machine-readable cutover evidence; never authorization to delete."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys

import pawn_action_private_r2_publish as pub
from pawn_action_source_admission import AdmissionError

HOST = "staging.pawnaction.shadowops.dpdns.org"
SHA = re.compile(r"[a-f0-9]{40}\Z")
REV = re.compile(r"[a-f0-9]{16}\Z")
IDENT = re.compile(r"[a-zA-Z0-9-]{1,128}\Z")
PREFIX = "PAWN_ACTION_CUTOVER_AUDIT "
MAX_AUDIT_BYTES = 16384


def exact(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def positive(value):
    return type(value) is int and value > 0


def parse_audit(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_AUDIT_BYTES + 1)
    if len(raw) > MAX_AUDIT_BYTES:
        raise AdmissionError("Oversized audit")
    lines = raw.decode("utf-8").splitlines()
    if len(lines) != 1 or not lines[0].startswith(PREFIX):
        raise AdmissionError("Expected exactly one successful audit")
    value = json.loads(lines[0][len(PREFIX):])
    if not isinstance(value, dict):
        raise AdmissionError("Invalid audit")
    return value


def build_receipt(manifest, audit, *, source_sha, infra_sha, run_id, attempt,
                  previous_sha="", previous_release=""):
    revision = manifest.get("release")
    if (not exact(source_sha, SHA) or not exact(infra_sha, SHA)
            or not exact(revision, REV) or manifest.get("sourceSha") != source_sha
            or not positive(run_id) or not positive(attempt)):
        raise AdmissionError("Invalid producing run or source identity")
    if (not isinstance(audit, dict) or audit.get("host") != HOST
            or audit.get("sourceSha") != source_sha or audit.get("release") != revision
            or not exact(audit.get("deploymentId"), IDENT)
            or not positive(audit.get("guestChecks"))
            or audit.get("authenticatedGameplay") != "not-tested"):
        raise AdmissionError("Audit does not match the admitted candidate")
    if bool(previous_sha) != bool(previous_release):
        raise AdmissionError("Incomplete predecessor")
    previous = None
    if previous_sha:
        if (not exact(previous_sha, SHA) or not exact(previous_release, REV)
                or previous_sha == source_sha or previous_release == revision):
            raise AdmissionError("Invalid predecessor")
        previous = {"sourceSha": previous_sha, "release": previous_release}

    source = manifest["sourceArtifact"]
    if (not positive(source.get("runId")) or not positive(source.get("artifactId"))
            or not exact(source.get("digest"), re.compile(r"sha256:[a-f0-9]{64}\Z"))):
        raise AdmissionError("Invalid source artifact identity")
    entries = manifest["files"]
    if (not pub.REQUIRED.issubset(entries) or not set(entries).issubset(pub.SUPPORTED)):
        raise AdmissionError("Unexpected release file set")
    files = []
    for name, row in sorted(entries.items()):
        if (row.get("key") != pub.PREFIX + revision + "/" + name
                or not exact(row.get("sha256"), pub.DIGEST)
                or not positive(row.get("bytes")) or row["bytes"] > 128 * 1024**2):
            raise AdmissionError("Invalid immutable object metadata")
        files.append({key: row[key] for key in ("key", "bytes", "sha256")})
    return {
        "schemaVersion": 1, "application": "pawn-action", "environment": "staging",
        "bucket": pub.BUCKET, "host": HOST, "sourceSha": source_sha,
        "release": revision, "deploymentId": audit["deploymentId"],
        "guestChecks": audit["guestChecks"], "authenticatedGameplay": "not-tested",
        "previous": previous, "producer": {
            "repository": "evilsysadmin/shadowops-infra",
            "workflow": "pawn-action-private-release.yml",
            "infraSha": infra_sha, "runId": run_id, "runAttempt": attempt,
        },
        "sourceArtifact": {key: source[key] for key in ("runId", "artifactId", "digest")},
        "files": files, "deletionAuthorized": False,
    }


def main(argv=None, environ=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--audit", required=True, type=Path)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--previous-sha", default="")
    parser.add_argument("--previous-release", default="")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    env = os.environ if environ is None else environ
    try:
        if (env.get("GITHUB_REPOSITORY") != "evilsysadmin/shadowops-infra"
                or env.get("GITHUB_REF") != "refs/heads/main"
                or env.get("GITHUB_EVENT_NAME") != "workflow_dispatch"):
            raise AdmissionError("Receipt requires protected main dispatch")
        manifest, _ = pub.entries_for(args.candidate, args.source_sha)
        receipt = build_receipt(manifest, parse_audit(args.audit),
                                source_sha=args.source_sha, infra_sha=env.get("GITHUB_SHA"),
                                run_id=int(env.get("GITHUB_RUN_ID", "")),
                                attempt=int(env.get("GITHUB_RUN_ATTEMPT", "")),
                                previous_sha=args.previous_sha,
                                previous_release=args.previous_release)
        with args.out.open("x", encoding="utf-8") as stream:
            json.dump(receipt, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
        print("PAWN_ACTION_RELEASE_RECEIPT_CREATED " + receipt["release"])
        return 0
    except (AdmissionError, OSError, ValueError, KeyError, TypeError, AttributeError):
        print("PAWN_ACTION_RELEASE_RECEIPT_BLOCKED: invalid or unavailable audited evidence", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
