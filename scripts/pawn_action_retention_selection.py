"""Offline receipt selection preview. Shape validation is not authentication.

No network, writes, approval tokens or deletion. A future caller must
authenticate producer provenance and independently audit the live anchor.
"""
import pawn_action_private_r2_publish as pub
import pawn_action_private_r2_retention as retention
import pawn_action_release_receipt as receipt
from pawn_action_source_admission import AdmissionError

MAX_RECEIPTS = 128


def canonical(value):
    try:
        rev = value["release"]
        files = value["files"]
        entries = {row["key"].removeprefix(pub.PREFIX + rev + "/"): row for row in files}
        if len(entries) != len(files):
            raise AdmissionError("Duplicate receipt object")
        previous = value["previous"] or {}
        producer = value["producer"]
        manifest = {"release": rev, "sourceSha": value["sourceSha"],
                    "sourceArtifact": value["sourceArtifact"], "files": entries}
        rebuilt = receipt.build_receipt(
            manifest, value, source_sha=value["sourceSha"],
            infra_sha=producer["infraSha"], run_id=producer["runId"],
            attempt=producer["runAttempt"], previous_sha=previous.get("sourceSha", ""),
            previous_release=previous.get("release", ""))
        if rebuilt != value:
            raise AdmissionError("Noncanonical release receipt")
        return rebuilt
    except (KeyError, AttributeError, TypeError, ValueError):
        raise AdmissionError("Malformed release receipt") from None


def receipt_chain(anchor, receipts):
    if not isinstance(receipts, list) or len(receipts) > MAX_RECEIPTS:
        raise AdmissionError("Invalid receipt collection")
    by_revision, source_ids, deployment_ids, producers = {}, set(), set(), set()
    for raw in receipts:
        row = canonical(raw)
        rev, sha, deploy = row["release"], row["sourceSha"], row["deploymentId"]
        producer = (row["producer"]["runId"], row["producer"]["runAttempt"])
        if rev in by_revision or sha in source_ids or deploy in deployment_ids or producer in producers:
            raise AdmissionError("Ambiguous receipt lineage")
        by_revision[rev] = row
        source_ids.add(sha)
        deployment_ids.add(deploy)
        producers.add(producer)
    active = by_revision.get(anchor["release"])
    if (active is None or active["sourceSha"] != anchor["sourceSha"]
            or active["deploymentId"] != anchor["deploymentId"]):
        raise AdmissionError("Receipt does not match live anchor")
    chain, seen = [], set()
    row = active
    while row is not None:
        rev = row["release"]
        if rev in seen:
            raise AdmissionError("Receipt lineage cycle")
        seen.add(rev)
        chain.append(row)
        prev = row["previous"]
        row = by_revision.get(prev["release"]) if prev else None
        if row is not None and row["sourceSha"] != prev["sourceSha"]:
            raise AdmissionError("Receipt predecessor source mismatch")
    return chain, by_revision, source_ids


def matches(existing, row):
    prefix = pub.PREFIX + row["release"] + "/"
    actual = {k: v for k, v in existing.items() if k.startswith(prefix)}
    return actual == {f["key"]: f["bytes"] for f in row["files"]}


def preview(existing, entries, *, anchor, candidate, source_sha, receipts):
    chain, by_revision, source_ids = receipt_chain(anchor, receipts)
    if len(chain) < 3:
        raise AdmissionError("Two contiguous rollback receipts required")
    if (candidate in by_revision or source_sha in source_ids
            or not receipt.exact(candidate, receipt.REV)
            or not receipt.exact(source_sha, receipt.SHA)):
        raise AdmissionError("Invalid or already deployed candidate")
    if not entries or any(not k.startswith(pub.PREFIX + candidate + "/") for k in entries):
        raise AdmissionError("Candidate inventory mismatch")

    for row in chain[:3]:
        if not matches(existing, row):
            raise AdmissionError("Protected release inventory differs from receipt")
    keep = [r["release"] for r in chain[:3]]
    eligible = [r for r in reversed(chain[3:]) if matches(existing, r)]
    report = pub.capacity_report(existing, entries)
    retire = []
    remaining = report["shortfallBytes"]
    for row in eligible:
        if remaining <= 0 or len(retire) >= retention.MAX_RETIRE:
            break
        retire.append(row["release"])
        remaining -= sum(f["bytes"] for f in row["files"])
    proposed = None
    if retire and remaining <= 0:
        proposed = retention.build_plan(existing, entries, anchor=anchor, candidate=candidate,
                                         source_sha=source_sha, retain=keep[1:], retire=retire)
    return {
        "mode": "receipt-selection-preview", "protectedReleases": keep + [candidate],
        "eligibleOldestFirst": [r["release"] for r in eligible],
        "suggestedRetireReleases": retire if proposed else [],
        "shortfallBytes": report["shortfallBytes"],
        "remainingShortfallBytes": max(0, remaining) if proposed else report["shortfallBytes"],
        "reclaimBytes": proposed["reclaimBytes"] if proposed else 0,
        "projectedBytes": proposed["projectedBytes"] if proposed else report["projectedBytes"],
        "status": "capacity-ok" if not report["shortfallBytes"] else
                  ("manual-plan-possible" if proposed else "insufficient-evidenced-capacity"),
        "receiptProvenance": "not-verified-by-preview",
        "writes": 0, "deletionAuthorized": False,
    }


# Preventive policy: retain the active release and its immediate predecessor.
# Unknown, changed and disconnected releases are never inferred disposable.
def cleanup_preview(existing, *, anchor, receipts, readback_limit):
    chain, _, _ = receipt_chain(anchor, receipts)
    if len(chain) < 2:
        raise AdmissionError("One contiguous rollback receipt required")
    protected = chain[:2]
    for row in protected:
        if not matches(existing, row):
            raise AdmissionError("Protected release inventory differs from receipt")
    keep = [r["release"] for r in protected]
    eligible = [r for r in reversed(chain[2:]) if matches(existing, r)]
    used = sum(f["bytes"] for r in protected for f in r["files"])
    if used > readback_limit:
        raise AdmissionError("Protected release readback exceeds budget")
    retire = []
    for row in eligible:
        size = sum(f["bytes"] for f in row["files"])
        if len(retire) >= retention.MAX_RETIRE or used + size > readback_limit:
            break
        retire.append(row["release"])
        used += size
    plan = None
    if retire:
        plan = retention.build_plan(existing, {}, anchor=anchor, candidate=None,
                                    source_sha=anchor["sourceSha"], retain=keep[1:], retire=retire)
    # No approval token: even a fully evidenced preview is not delete authority.
    return {"mode": "two-release-cleanup-preview", "protectedReleases": keep,
            "eligibleOldestFirst": [r["release"] for r in eligible],
            "suggestedRetireReleases": retire,
            "reclaimBytes": plan["reclaimBytes"] if plan else 0,
            "remainingBytes": plan["remainingBytes"] if plan else sum(existing.values()),
            "status": "manual-plan-possible" if plan else
                      ("readback-budget-insufficient" if eligible else "no-evidenced-retirement"),
            "writes": 0, "deletionAuthorized": False}
