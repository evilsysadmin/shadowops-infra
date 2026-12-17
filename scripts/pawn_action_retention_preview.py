"""Read-only, serialized staging retention diagnostic. No deletion authority."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

import pawn_action_private_r2_publish as pub
import pawn_action_private_r2_retention as retention
import pawn_action_receipt_provenance as provenance
import pawn_action_retention_selection as selection
from cloudflare_control_plane import CloudflareReadClient
from pawn_action_private_r2_create import BucketCreator, BucketInventory
from pawn_action_source_admission import AdmissionError, GithubReader, REPO, SHA, admit

MAX_RUNS = 24
# Do not increase the maximum diagnostic download when increasing storage.
MAX_READBACK_BYTES = 512 * 1024**2


def discover(reader):
    """Bounded history window, never evidence of absence outside that window."""
    result = reader.get(
        f"{provenance.PREFIX}/actions/workflows/{provenance.WORKFLOW_ID}/runs"
        f"?branch=main&event=workflow_dispatch&status=success&per_page={MAX_RUNS}"
    )
    runs = result.get("workflow_runs") if isinstance(result, dict) else None
    if not isinstance(runs, list) or len(runs) > MAX_RUNS:
        raise AdmissionError("Receipt workflow inventory unavailable")
    receipts, seen = [], set()
    for run in runs:
        if not isinstance(run, dict):
            raise AdmissionError("Malformed receipt workflow inventory")
        run_id, attempt = run.get("id"), run.get("run_attempt")
        if not provenance.positive(run_id) or not provenance.positive(attempt) or run_id in seen:
            raise AdmissionError("Ambiguous receipt workflow inventory")
        seen.add(run_id)
        provenance.run_identity(run, run_id, attempt)
        result = reader.get(f"{provenance.PREFIX}/actions/runs/{run_id}/artifacts?per_page=100")
        artifacts = provenance.complete_rows(result, "artifacts")
        name = f"pawn-action-release-receipt-{run_id}-{attempt}"
        matches = [row for row in artifacts if row.get("name") == name]
        if not matches:
            continue  # Historical, audit, cleanup or no-op runs need not emit a receipt.
        if len(matches) != 1 or not provenance.positive(matches[0].get("id")):
            raise AdmissionError("Ambiguous receipt artifact")
        if matches[0].get("expired") is True:
            continue  # No inference from expired evidence.
        receipts.append(provenance.read_receipt(reader, run_id, attempt, matches[0]["id"]))
    return receipts


def require_ahead(reader, previous, current):
    if (not isinstance(previous, str) or not SHA.fullmatch(previous)
            or not isinstance(current, str) or not SHA.fullmatch(current)
            or previous == current):
        raise AdmissionError("Invalid source lineage pair")
    result = reader.get(f"/repos/{REPO}/compare/{previous}...{current}?per_page=1")
    if not (isinstance(result, dict) and result.get("status") == "ahead"
            and type(result.get("ahead_by")) is int and result["ahead_by"] > 0
            and type(result.get("behind_by")) is int and result["behind_by"] == 0
            and isinstance(result.get("base_commit"), dict)
            and result["base_commit"].get("sha") == previous
            and isinstance(result.get("merge_base_commit"), dict)
            and result["merge_base_commit"].get("sha") == previous):
        raise AdmissionError("Receipt source lineage is not a strict main ancestor")


def verify_selected_bytes(client, chain, revisions):
    """Stream exact protected and proposed-retirement bytes, bounded by the bucket budget."""
    if len(revisions) != len(set(revisions)):
        raise AdmissionError("Duplicate readback release")
    by_revision = {row["release"]: row for row in chain}
    rows = []
    for revision in revisions:
        if revision not in by_revision:
            raise AdmissionError("Readback release not in authenticated chain")
        rows.extend(selection.canonical(by_revision[revision])["files"])
    total = sum(row["bytes"] for row in rows)
    if not 0 < total <= min(pub.MAX_BYTES, MAX_READBACK_BYTES):
        raise AdmissionError("Readback exceeds private release budget")
    for row in rows:
        pub.verify_remote(client, row["key"], row)
    return {"releases": list(revisions), "objects": len(rows), "bytes": total,
            "algorithm": "sha256", "status": "verified"}


def diagnose(existing, entries, *, anchor, candidate, source_sha, reader, source_reader, client):
    capacity = pub.capacity_report(existing, entries)
    base = {"mode": "authenticated-retention-preview", "anchor": anchor,
            "candidateRelease": candidate, "sourceSha": source_sha,
            "capacity": capacity, "historyWindow": MAX_RUNS, "writes": 0,
            "deletionAuthorized": False, "suggestedRetireReleases": []}
    if not capacity["shortfallBytes"]:
        return {**base, "status": "capacity-ok"}
    require_ahead(source_reader, anchor["sourceSha"], source_sha)
    receipts = discover(reader)
    chain = authenticated_chain(receipts, anchor, source_reader)
    if not chain:
        return {**base, "status": "manual-review-required", "reason": "active-receipt-unavailable",
                "authenticatedReceipts": len(receipts)}
    if len(chain) < 3:
        return {**base, "status": "manual-review-required", "reason": "rollback-receipts-unavailable",
                "authenticatedReceipts": len(receipts)}
    result = selection.preview(existing, entries, anchor=anchor, candidate=candidate,
                               source_sha=source_sha, receipts=chain)
    readback = None
    if result["suggestedRetireReleases"]:
        readback = verify_selected_bytes(
            client, chain, [r["release"] for r in chain[:3]] + result["suggestedRetireReleases"])
    return {**base, "status": result["status"], "authenticatedReceipts": len(receipts),
            "verifiedChainLength": len(chain), "selection": result,
            "suggestedRetireReleases": result["suggestedRetireReleases"],
            "receiptProvenance": "verified-exact-run-attempt-artifact",
            "sourceLineage": "verified-strict-ancestors",
            "objectContentReadback": readback if readback is not None else "not-required"}


def authenticated_chain(receipts, anchor, source_reader):
    by_revision = {}
    for row in receipts:
        if row["release"] in by_revision:
            raise AdmissionError("Ambiguous authenticated receipt")
        by_revision[row["release"]] = row
    active = by_revision.get(anchor["release"])
    if active is None:
        return []
    if (active["sourceSha"] != anchor["sourceSha"]
            or active["deploymentId"] != anchor["deploymentId"]):
        raise AdmissionError("Authenticated receipt differs from audited live anchor")
    chain, seen = [], set()
    row = active
    while row is not None:
        if row["release"] in seen:
            raise AdmissionError("Receipt lineage cycle")
        seen.add(row["release"])
        chain.append(row)
        predecessor = row["previous"]
        older = by_revision.get(predecessor["release"]) if predecessor else None
        if older is not None:
            if older["sourceSha"] != predecessor["sourceSha"]:
                raise AdmissionError("Authenticated predecessor mismatch")
            require_ahead(source_reader, older["sourceSha"], row["sourceSha"])
        row = older
    return chain


def diagnose_cleanup(existing, *, anchor, reader, source_reader, client):
    receipts = discover(reader)
    chain = authenticated_chain(receipts, anchor, source_reader)
    base = {"mode": "authenticated-two-release-cleanup-preview", "anchor": anchor,
            "authenticatedReceipts": len(receipts), "verifiedChainLength": len(chain),
            "historyWindow": MAX_RUNS, "writes": 0, "deletionAuthorized": False,
            "suggestedRetireReleases": []}
    if len(chain) < 2:
        return {**base, "status": "manual-review-required",
                "reason": "active-or-rollback-receipt-unavailable"}
    result = selection.cleanup_preview(existing, anchor=anchor, receipts=chain,
                                       readback_limit=min(pub.MAX_BYTES, MAX_READBACK_BYTES))
    readback = verify_selected_bytes(
        client, chain, result["protectedReleases"] + result["suggestedRetireReleases"])
    return {**base, "status": result["status"], "selection": result,
            "suggestedRetireReleases": result["suggestedRetireReleases"],
            "receiptProvenance": "verified-exact-run-attempt-artifact",
            "sourceLineage": "verified-strict-ancestors",
            "objectContentReadback": readback}


def main(argv=None, environ=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--cleanup-only", action="store_true")
    args = parser.parse_args(argv)
    env = os.environ if environ is None else environ
    try:
        if (env.get("GITHUB_REPOSITORY") != provenance.REPO
                or env.get("GITHUB_REF") != "refs/heads/main"
                or env.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
                or env.get("OPERATION") != ("receipt-cleanup-preview" if args.cleanup_only else "receipt-preview")):
            raise AdmissionError("Preview requires protected main dispatch")
        if args.cleanup_only != (args.candidate is None) or not SHA.fullmatch(args.source_sha):
            raise AdmissionError("Exact source SHA and matching preview mode required")
        source_reader = GithubReader(env.get("GH_TOKEN", ""))
        if not args.cleanup_only:
            manifest, entries = pub.entries_for(args.candidate, args.source_sha)
            pub.require_receipt(manifest, admit(source_reader, args.source_sha))
            for path, data in entries.values():
                if pub._sha_file(path) != data["sha256"]:
                    raise AdmissionError("Candidate bytes changed")
        privacy = BucketInventory(BucketCreator(env))
        pub.private(privacy)
        cloud = CloudflareReadClient({**env, "CLOUDFLARE_API_TOKEN":
                                      env.get("CLOUDFLARE_INVENTORY_READ_TOKEN", "")})
        anchor = retention.live_anchor(cloud)
        client = pub.create_client(env, no_retry=True)
        existing = pub.inventory(client)
        reader = provenance.Reader(env.get("INFRA_ACTIONS_READ_TOKEN", ""))
        if args.cleanup_only:
            if args.source_sha != anchor["sourceSha"]:
                raise AdmissionError("Cleanup preview requires exact deployed source SHA")
            result = diagnose_cleanup(existing, anchor=anchor, reader=reader,
                                      source_reader=source_reader, client=client)
        else:
            result = diagnose(existing, entries, anchor=anchor, candidate=manifest["release"],
                              source_sha=args.source_sha, reader=reader,
                              source_reader=source_reader, client=client)
        pub.private(privacy)
        retention.assert_anchor(cloud, anchor)
        if pub.inventory(client) != existing:
            raise AdmissionError("Inventory changed during preview")
        if not args.cleanup_only:
            pub.require_receipt(manifest, admit(source_reader, args.source_sha))
        print("PAWN_ACTION_RECEIPT_PREVIEW " + json.dumps(result, sort_keys=True))
        return 0
    except Exception:
        print("PAWN_ACTION_RECEIPT_PREVIEW_BLOCKED: incomplete or changed evidence; no writes", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
