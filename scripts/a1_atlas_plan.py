#!/usr/bin/env python3
"""Read-only plan for canonicalizing Identity staging Atlas configuration.

The proposed path is NOT admitted by existing deploy operators. Never copy,
write, rotate, activate, restart, or print private config values here.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys

import a1_atlas_binding_inventory as inventory
import a1_atlas_doctor as doctor
from identity_staging_atlas import DATABASE

MANIFEST = Path(__file__).resolve().parents[1] / "config/identity/a1-atlas-binding.json"


class PlanBlocked(ValueError):
    pass


def desired(manifest):
    expected = {
        "schema_version": 1,
        "environment": "staging",
        "service": "identity-staging",
        "database": DATABASE,
        "provider": "mongodb-atlas",
        "canonical_config": inventory.CANONICAL,
        "consumer_policy": "preserve-observed-exactly",
        "apply_enabled": False,
    }
    if encoded(manifest) != encoded(expected):
        raise PlanBlocked("invalid-canonical-binding-contract")
    return expected


def encoded(value):
    # JSON comparison distinguishes booleans from integers. Never export this.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def plan(manifest, registered, observe, load):
    target = desired(manifest)["canonical_config"]
    first = observe()
    reverse = {label: path for path, label in inventory.KNOWN.items()}
    active_path = reverse.get(first.get("binding"))
    if not active_path or first["binding"] == "local-policy-path":
        raise PlanBlocked("atlas-binding-not-observed")

    active = load(Path(active_path))
    report = doctor.audit_config(active, registered)
    active_encoded = encoded(active)

    def read_candidate():
        try:
            candidate = load(Path(target))
        except FileNotFoundError:
            return None
        return candidate

    candidate = active if active_path == target else read_candidate()
    if candidate is None:
        status = "candidate-absent"
    elif encoded(candidate) != active_encoded:
        status = "candidate-conflict"
    elif active_path == target:
        status = "canonical-path-observed"
    else:
        status = "candidate-equivalent"

    # Re-read both observations. This detects some concurrent edits, not
    # every possible ABA race or mounted-inode mismatch.
    if encoded(load(Path(active_path))) != active_encoded:
        raise PlanBlocked("active-file-changed-during-plan")
    if active_path != target and encoded(read_candidate()) != encoded(candidate):
        raise PlanBlocked("candidate-changed-during-plan")
    if observe() != first:
        raise PlanBlocked("binding-changed-during-plan")

    return {
        "schema_version": 1,
        "environment": "staging",
        "service": "identity-staging",
        "observed_binding": first["binding"],
        "observed_image": first["image"],
        "observed_revision": first["revision"],
        "desired_binding": "atlas-canonical-path",
        "configured_audiences": report["configured_audiences"],
        "status": status,
        "candidate_contents_match": candidate is not None and status != "candidate-conflict",
        "host_config_policy_verified": True,
        "database_binding_verified": False,
        "atlas_permissions_verified": False,
        "mounted_file_contents_verified": False,
        "consumer_readiness_verified": False,
        "canonical_migration_verified": False,
        "apply_admitted": False,
        "required_evidence": [
            "live-mounted-config", "effective-atlas-grants", "verified-backup",
            "admitted-image-and-rollback", "authenticated-consumer-journeys",
            "reviewed-canonical-release-operator",
        ],
    }


def main():
    if len(sys.argv) != 1 or os.geteuid() != 0:
        print("A1_ATLAS_PLAN_BLOCKED root-local-no-arguments-required", file=sys.stderr)
        return 2
    try:
        manifest = doctor.decode(MANIFEST.read_bytes())
        registered = doctor.registered_audiences(doctor.decode(doctor.CONTRACT.read_bytes()))
        result = plan(manifest, registered, inventory.census, doctor.read_private)
    except PlanBlocked as exc:
        print("A1_ATLAS_PLAN_BLOCKED " + str(exc), file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        print("A1_ATLAS_PLAN_BLOCKED observation-unavailable", file=sys.stderr)
        return 1
    print("A1_ATLAS_PLAN_OBSERVED " + json.dumps(result, sort_keys=True))
    return 0 if result["status"] != "candidate-conflict" else 1


if __name__ == "__main__":
    sys.exit(main())
