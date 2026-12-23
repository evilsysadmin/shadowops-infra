"""Post-cutover two-release retention, only in the serialized normal release job.

The reviewed workflow authorizes this exact policy, not arbitrary IDs.
Historical evidence comes from completed successful producer attempts; the
fresh receipt is rebuilt from the admitted package and current cutover audit.
Unknown objects, incomplete evidence and changed state are never deleted.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

import pawn_action_private_r2_publish as pub
import pawn_action_private_r2_retention as retention
import pawn_action_receipt_provenance as provenance
import pawn_action_retention_preview as preview
import pawn_action_retention_selection as selection
import pawn_action_release_receipt as receipt
import pawn_action_infra_revision as revision
from cloudflare_control_plane import CloudflareReadClient
from pawn_action_private_r2_create import BucketCreator, BucketInventory
from pawn_action_source_admission import AdmissionError, GithubReader


def fresh_receipt(candidate, audit, saved, env):
    if (env.get("GITHUB_REPOSITORY") != provenance.REPO
            or env.get("GITHUB_REF") != "refs/heads/main"
            or env.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or env.get("GITHUB_WORKFLOW_REF") != provenance.REPO + "/" + provenance.WORKFLOW + "@refs/heads/main"
            or env.get("GITHUB_JOB") != "release"
            or env.get("OPERATION") != "release"
            or env.get("RECONCILE_ACTION") != "update"):
        raise AdmissionError("Automatic retention requires successful normal release context")
    source_sha = env.get("SOURCE_SHA", "")
    manifest, entries = pub.entries_for(candidate, source_sha)
    for path, row in entries.values():
        if pub._sha_file(path) != row["sha256"]:
            raise AdmissionError("Admitted package changed after cutover")
    expected = receipt.build_receipt(
        manifest, receipt.parse_audit(audit), source_sha=source_sha,
        infra_sha=env.get("GITHUB_SHA"), run_id=int(env.get("GITHUB_RUN_ID", "")),
        attempt=int(env.get("GITHUB_RUN_ATTEMPT", "")),
        previous_sha=env.get("PREVIOUS_SOURCE_SHA", ""),
        previous_release=env.get("PREVIOUS_RELEASE", ""))
    if expected["previous"] is None:
        raise AdmissionError("Normal release predecessor required")
    with saved.open("rb") as stream:
        raw = stream.read(provenance.MAX_RECEIPT + 1)
    if len(raw) > provenance.MAX_RECEIPT or json.loads(raw) != expected:
        raise AdmissionError("Fresh saved receipt differs from audited package")
    return expected


def retain_two(client, *, anchor, current, history, source_reader, guard):
    # The current in-progress run must not masquerade as historical evidence.
    if any(row["producer"]["runId"] == current["producer"]["runId"] for row in history):
        raise AdmissionError("Current producer unexpectedly present in completed history")
    chain = preview.authenticated_chain([current, *history], anchor, source_reader)
    if len(chain) < 2:
        return {"status": "manual-review-required", "reason": "rollback-receipt-unavailable", "writes": 0}
    existing = pub.inventory(client)
    result = selection.cleanup_preview(existing, anchor=anchor, receipts=chain,
                                       readback_limit=min(pub.MAX_BYTES, preview.MAX_READBACK_BYTES))
    keep = result["protectedReleases"]
    retired = result["suggestedRetireReleases"]
    preview.verify_selected_bytes(client, chain, keep + retired)
    guard()
    if pub.inventory(client) != existing:
        raise AdmissionError("Inventory changed during automatic retention")
    if not retired:
        return {"status": result["status"], "protectedReleases": keep,
                "remainingBytes": sum(existing.values()), "writes": 0}
    opts = dict(anchor=anchor, candidate=None, source_sha=anchor["sourceSha"],
                retain=keep[1:], retire=retired)
    plan = retention.build_plan(existing, {}, **opts)
    # The policy is authorized by reviewed workflow code, never a user-supplied
    # confirmation or release list. Reuse the exact inventory-bound executor.
    applied = retention.apply_plan(client, {}, confirmation=plan["confirmation"],
                                   guard=guard, **opts)
    return {"status": "verified", "protectedReleases": keep,
            "retiredReleases": retired, "writes": applied["writes"],
            "reclaimBytes": applied["reclaimBytes"],
            "remainingBytes": applied["verifiedRemainingBytes"]}


def main(argv=None, environ=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--audit", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args(argv)
    env = os.environ if environ is None else environ
    try:
        current = fresh_receipt(args.candidate, args.audit, args.receipt, env)
        infra = provenance.Reader(env.get("INFRA_ACTIONS_READ_TOKEN", ""))
        source = GithubReader(env.get("GH_TOKEN", ""))
        privacy = BucketInventory(BucketCreator(env))
        cloud = CloudflareReadClient({**env, "CLOUDFLARE_API_TOKEN":
                                      env.get("CLOUDFLARE_INVENTORY_READ_TOKEN", "")})
        def fence():
            revision.fence(lambda path: infra.get("/" + path), env.get("GITHUB_SHA", ""))
            pub.private(privacy)
        fence()
        anchor = retention.live_anchor(cloud)
        if any(anchor[k] != current[k] for k in ("release", "sourceSha", "deploymentId")):
            raise AdmissionError("Fresh cutover differs from live deployment")
        def guard():
            fence()
            retention.assert_anchor(cloud, anchor)
        history = preview.discover(infra)
        client = pub.create_client(env, no_retry=True)
        result = retain_two(client, anchor=anchor, current=current, history=history,
                            source_reader=source, guard=guard)
        if retention.live_anchor(cloud) != anchor:
            raise AdmissionError("Live deployment changed during retention")
        print("PAWN_ACTION_AUTO_RETENTION " + json.dumps(result, sort_keys=True))
        if result["status"] == "manual-review-required":
            print("::warning::Pawn Action retention deferred: rollback evidence unavailable")
        return 0
    except revision.RevisionError:
        # Distinguish the revision fence without exposing provider details.
        # It may have tripped after a partial deletion: no blind retry.
        print("PAWN_ACTION_AUTO_RETENTION_BLOCKED: Infra revision fence; inspect inventory before retry", file=sys.stderr)
        return 1
    except Exception:
        # A failed delete may be partial; never retry or assert zero writes.
        print("PAWN_ACTION_AUTO_RETENTION_BLOCKED: incomplete or changed evidence, or uncertain retirement; inspect inventory before retry", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
