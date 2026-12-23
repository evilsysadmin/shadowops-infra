#!/usr/bin/env python3
"""Explicit, inventory-bound retirement in the serialized private staging workflow.

Only the dedicated Pawn Action bucket. The canonical deployment and one or two
explicitly selected rollback releases are protected, plus a candidate when
planning a publication. Cleanup-only instead pins the deployed source SHA.
Never infer age/order from a digest. Exact plan confirmation authorizes retirement.
No automatic lifecycle, Pages deletion, public assets or changes to Identity.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

import pawn_action_private_r2_publish as pub
import pawn_action_first_cutover as cutover
import pawn_action_protected_pages as protected
from cloudflare_control_plane import CloudflareReadClient
from pawn_action_private_r2_create import BucketCreator, BucketInventory
from pawn_action_source_admission import AdmissionError, GithubReader, admit

REVISION = re.compile(r"[a-f0-9]{16}\Z")
CONFIRMATION = re.compile(r"sha256:[a-f0-9]{64}\Z")
MAX_RETIRE = 32


def revisions(value, *, count=None, maximum=MAX_RETIRE):
    result = value.split(",") if isinstance(value, str) else []
    if (not result or len(result) > maximum or
            (count is not None and len(result) != count) or
            len(result) != len(set(result)) or
            any(not REVISION.fullmatch(item) for item in result)):
        raise AdmissionError("Explicit unique release IDs required")
    return sorted(result)


def digest(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def build_plan(existing, entries, *, anchor, candidate, source_sha, retain, retire):
    active = anchor["release"]
    cleanup_only = candidate is None
    keep = {active, *retain}
    if not cleanup_only:
        keep.add(candidate)
    if cleanup_only and (entries or source_sha != anchor["sourceSha"]):
        raise AdmissionError("Cleanup requires the exact deployed source SHA and no candidate")
    if (not REVISION.fullmatch(active)
            or (not cleanup_only and not REVISION.fullmatch(candidate))
            or not cutover.SHA.fullmatch(source_sha)
            or len(retain) not in (1, 2) or len(set(retain)) != len(retain)
            or active in retain or candidate in retain
            or not retire or len(retire) > MAX_RETIRE or len(set(retire)) != len(retire)
            or any(not REVISION.fullmatch(x) for x in [*retain, *retire])
            or set(retire) & keep):
        raise AdmissionError("Invalid retention set or protected release selected")

    groups = {}
    unknown = set()
    for key, size in existing.items():
        if (not isinstance(key, str) or not key.startswith(pub.PREFIX)
                or type(size) is not int or size < 0):
            raise AdmissionError("Invalid dedicated private inventory")
        relative = key.removeprefix(pub.PREFIX)
        revision, sep, name = relative.partition("/")
        if not sep or not REVISION.fullmatch(revision):
            continue  # Unclassified bytes stay in inventory, never deleted.
        if name not in pub.SUPPORTED or size <= 0:
            unknown.add(revision)
            continue
        groups.setdefault(revision, {})[name] = key

    # Active and the named rollback sets must contain the required runtime
    # files. Presence is not a new SHA256 or authenticated gameplay receipt.
    for revision in [active, *retain]:
        if (revision in unknown or
                not pub.REQUIRED.issubset(groups.get(revision, {}))):
            raise AdmissionError("Retained release missing required files or has unknown objects")
    keys = []
    for revision in sorted(retire):
        if revision in unknown or revision not in groups:
            raise AdmissionError("Retirement release absent or contains unclassified objects")
        keys.extend(sorted(groups[revision].values()))

    remaining = {key: size for key, size in existing.items() if key not in set(keys)}
    capacity = pub.capacity_report(remaining, entries)
    report = {
        "bucket": pub.BUCKET, "anchor": anchor, "candidateRelease": candidate,
        "sourceSha": source_sha, "rollbackReleases": sorted(retain),
        "protectedReleases": sorted(keep), "retireReleases": sorted(retire),
        "inventoryDigest": digest(existing),
        "retireObjects": [{"key": key, "bytes": existing[key]} for key in keys],
        "reclaimBytes": sum(existing[key] for key in keys),
        "remainingBytes": sum(remaining.values()),
        "projectedBytes": capacity["projectedBytes"],
        "shortfallBytes": capacity["shortfallBytes"],
        "limitBytes": pub.MAX_BYTES, "writes": 0,
    }
    if cleanup_only:
        report.update({"mode": "cleanup-only",
                       "availableBytesAfter": max(0, pub.MAX_BYTES - report["remainingBytes"]),
                       "publicationCapacityVerified": False})
    return {**report, "confirmation": digest(report)}


def project(reader):
    _, result = reader.get(f"/accounts/{reader.account}/pages/projects/{cutover.PROJECT}")
    if not isinstance(result, dict):
        raise AdmissionError("Canonical deployment inventory unavailable")
    return result


def live_anchor(reader):
    data = project(reader)
    try:
        active = data["deployment_configs"]["production"]["env_vars"][protected.REVISION_KEY]["value"]
        sha = data["canonical_deployment"]["deployment_trigger"]["metadata"]["commit_hash"]
    except (KeyError, TypeError):
        raise AdmissionError("Canonical release identity unavailable") from None
    if not isinstance(active, str) or not REVISION.fullmatch(active) or not isinstance(sha, str) or not cutover.SHA.fullmatch(sha):
        raise AdmissionError("Canonical release identity malformed")
    evidence = cutover.audit(reader, sha, active)
    ident = cutover.previous_deployment(project(reader), sha, active, expected_id=evidence["deploymentId"])
    return {"release": active, "sourceSha": sha, "deploymentId": ident}


def assert_anchor(reader, anchor):
    cutover.previous_deployment(project(reader), anchor["sourceSha"], anchor["release"],
                               expected_id=anchor["deploymentId"])


def apply_plan(client, entries, *, anchor, candidate, source_sha, retain, retire,
               confirmation, guard):
    before = pub.inventory(client)
    plan = build_plan(before, entries, anchor=anchor, candidate=candidate,
                      source_sha=source_sha, retain=retain, retire=retire)
    if not CONFIRMATION.fullmatch(confirmation) or confirmation != plan["confirmation"]:
        raise AdmissionError("Retention inventory or approval changed; regenerate plan")
    if plan["shortfallBytes"] or not plan["retireObjects"]:
        raise AdmissionError("Approved retirement would not restore required capacity")
    guard()
    if pub.inventory(client) != before:
        raise AdmissionError("Private inventory changed before retirement")
    # Only the serialized protected workflow may write this bucket. Check the
    # canonical fence again before each named release, never wildcard-delete.
    deleted = set()
    previous = None
    for row in plan["retireObjects"]:
        key = row["key"]
        revision = key.removeprefix(pub.PREFIX).split("/", 1)[0]
        if revision != previous:
            guard()
            previous = revision
        try:
            result = client.delete_object(Bucket=pub.BUCKET, Key=key)
            if result.get("ResponseMetadata", {}).get("HTTPStatusCode") != 204:
                raise ValueError("Unverified response")
        except Exception:
            raise AdmissionError("Private retirement outcome uncertain; stop and re-inventory, never blind retry") from None
        deleted.add(key)
    expected = {key: size for key, size in before.items() if key not in deleted}
    if pub.inventory(client) != expected:
        raise AdmissionError("Post-retirement inventory differs; stop before publication")
    guard()
    return {**plan, "writes": len(deleted), "deletedObjects": len(deleted),
            "verifiedRemainingBytes": sum(expected.values())}


def main(argv=None, environ=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("plan", "apply"))
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--cleanup-only", action="store_true")
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--retain-releases", required=True)
    parser.add_argument("--retire-releases", required=True)
    parser.add_argument("--confirm-plan", default="")
    args = parser.parse_args(argv)
    env = os.environ if environ is None else environ
    try:
        retain = revisions(args.retain_releases, maximum=2)
        retire = revisions(args.retire_releases)
        if ((args.action == "plan" and args.confirm_plan) or
                (args.action == "apply" and not CONFIRMATION.fullmatch(args.confirm_plan))):
            raise AdmissionError("Apply requires exact prior plan confirmation")
        if args.cleanup_only != (args.candidate is None):
            raise AdmissionError("Choose cleanup-only without candidate or candidate-bound retention")
        if not cutover.SHA.fullmatch(args.source_sha):
            raise AdmissionError("Exact source SHA required")
        if args.cleanup_only:
            manifest, entries = None, {}
        else:
            manifest, entries = pub.entries_for(args.candidate, args.source_sha)
            receipt = admit(GithubReader(env.get("GH_TOKEN", "")), args.source_sha)
            pub.require_receipt(manifest, receipt)
            for path, data in entries.values():
                if pub._sha_file(path) != data["sha256"]:
                    raise AdmissionError("Candidate changed after source admission")
        privacy = BucketInventory(BucketCreator(env))
        pub.private(privacy)
        # Pages inventory uses its independently configured read token.
        reader = CloudflareReadClient({**env, "CLOUDFLARE_API_TOKEN":
                                      env.get("CLOUDFLARE_INVENTORY_READ_TOKEN", "")})
        anchor = live_anchor(reader)
        if args.cleanup_only and args.source_sha != anchor["sourceSha"]:
            raise AdmissionError("Cleanup requires the exact currently deployed source SHA")
        client = pub.create_client(env, no_retry=True)
        options = dict(anchor=anchor, candidate=None if manifest is None else manifest["release"],
                       source_sha=args.source_sha, retain=retain, retire=retire)
        if args.action == "plan":
            result = build_plan(pub.inventory(client), entries, **options)
            pub.private(privacy)
            assert_anchor(reader, anchor)
            print("PAWN_ACTION_PRIVATE_R2_RETENTION_PLAN " + json.dumps(result, sort_keys=True))
            return 0

        def guard():
            pub.private(privacy)
            assert_anchor(reader, anchor)

        # A publication-bound plan still requires current green source.
        # Cleanup-only has no candidate, upload or publication; its authority
        # is the exact live anchor, explicit IDs and inventory-bound approval.
        if not args.cleanup_only:
            pub.require_receipt(manifest, admit(GithubReader(env.get("GH_TOKEN", "")), args.source_sha))
        result = apply_plan(client, entries, confirmation=args.confirm_plan, guard=guard, **options)
        if live_anchor(reader) != anchor:
            raise AdmissionError("Canonical release changed during retirement")
        print("PAWN_ACTION_PRIVATE_R2_RETENTION_VERIFIED " + json.dumps(result, sort_keys=True))
        return 0
    except AdmissionError as exc:
        print("PAWN_ACTION_PRIVATE_R2_RETENTION_BLOCKED: " + str(exc), file=sys.stderr)
        return 1
    except Exception:
        print("PAWN_ACTION_PRIVATE_R2_RETENTION_BLOCKED: verification or transport failure; inspect before retry", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
