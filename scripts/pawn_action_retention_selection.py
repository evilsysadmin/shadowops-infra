"""Read-only selection from an independently authenticated receipt chain.

The caller must authenticate receipt artifacts and producing workflow attempts.
This module is not an authorization source and has no network/write operations.
Unknown releases are never selected by age, digest ordering or size alone.
"""
from __future__ import annotations

import re
import pawn_action_private_r2_publish as pub
import pawn_action_release_receipt as evidence
from pawn_action_source_admission import AdmissionError

MAX_RECEIPTS = 128
KEEP = 3

def checked_receipt(row):
    # Reuse the producer's validation, then require an exact canonical record.
    if not isinstance(row, dict):
        raise AdmissionError("Invalid release receipt")
    try:
        producer = row["producer"]
        previous = row["previous"]
        files = row["files"]
        if not isinstance(files, list) or not 1 <= len(files) <= len(pub.SUPPORTED):
            raise AdmissionError("Invalid receipt file list")
        prefix = pub.PREFIX + row["release"] + "/"
        entries = {}
        for file in files:
            key = file["key"]
            if not isinstance(key, str) or not key.startswith(prefix):
                raise AdmissionError("Receipt object outside release")
            name = key.removeprefix(prefix)
            if name in entries:
                raise AdmissionError("Duplicate receipt object")
            entries[name] = file
        manifest = {"release": row["release"], "sourceSha": row["sourceSha"],
                    "sourceArtifact": row["sourceArtifact"], "files": entries}
        canonical = evidence.build_receipt(
            manifest, row, source_sha=row["sourceSha"],
            infra_sha=producer["infraSha"], run_id=producer["runId"],
            attempt=producer["runAttempt"],
            previous_sha=previous["sourceSha"] if previous is not None else "",
            previous_release=previous["release"] if previous is not None else "")
        if canonical != row:
            raise AdmissionError("Noncanonical release receipt")
        return row
    except (KeyError, TypeError, AttributeError, ValueError):
        raise AdmissionError("Malformed release receipt") from None

def select(receipts, inventory, *, anchor, candidate):
    """Propose older chain members; never return a deletion approval."""
    if not isinstance(receipts, list) or not 1 <= len(receipts) <= MAX_RECEIPTS:
        raise AdmissionError("Bounded receipt history required")
    if not evidence.exact(candidate, evidence.REV):
        raise AdmissionError("Exact candidate release required")
    if not isinstance(inventory, dict) or any(
        not isinstance(k, str) or not k.startswith(pub.PREFIX)
        or type(v) is not int or v < 0 for k, v in inventory.items()):
        raise AdmissionError("Invalid dedicated inventory")
    by_release = {}
    producers = set()
    for raw in receipts:
        row = checked_receipt(raw)
        revision = row["release"]
        producer = (row["producer"]["runId"], row["producer"]["runAttempt"])
        if revision in by_release or producer in producers:
            raise AdmissionError("Ambiguous receipt history")
        by_release[revision] = row
        producers.add(producer)
    active = by_release.get(anchor.get("release"))
    if not active or any(active[k] != anchor.get(k) for k in ("release", "sourceSha", "deploymentId")):
        raise AdmissionError("Missing canonical receipt")
    chain = []
    seen = set()
    current = active
    while current is not None:
        revision = current["release"]
        if revision in seen:
            raise AdmissionError("Cyclic receipt history")
        seen.add(revision)
        chain.append(current)
        predecessor = current["previous"]
        if predecessor is None:
            break
        current = by_release.get(predecessor["release"])
        if current is not None and current["sourceSha"] != predecessor["sourceSha"]:
            raise AdmissionError("Predecessor source mismatch")
    if len(chain) < KEEP:
        raise AdmissionError("Two verified rollback receipts required")

    def matches(row):
        prefix = pub.PREFIX + row["release"] + "/"
        expected = {f["key"]: f["bytes"] for f in row["files"]}
        actual = {k: v for k, v in inventory.items() if k.startswith(prefix)}
        return actual == expected

    protected = {row["release"] for row in chain[:KEEP]}
    if not all(matches(row) for row in chain[:KEEP]):
        raise AdmissionError("Protected inventory differs from receipt")
    protected.add(candidate)
    # Choose only older, fully matching releases in the canonical lineage.
    # An unknown/missing/mismatched group is left untouched, including any
    # historical orphan branches not represented in that lineage.
    retire = [row["release"] for row in reversed(chain[KEEP:])
              if row["release"] not in protected and matches(row)]
    if len(retire) > 32:
        retire = retire[:32]
    return {"rollbackReleases": [r["release"] for r in chain[1:KEEP]],
            "protectedReleases": sorted(protected), "retireCandidates": retire,
            "reclaimBytes": sum(size for key, size in inventory.items()
                                if any(key.startswith(pub.PREFIX + r + "/") for r in retire)),
            "deletionAuthorized": False, "writes": 0}
