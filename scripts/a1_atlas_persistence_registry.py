#!/usr/bin/env python3
"""Offline persistence registry validator; no network, credentials or apply."""
import json
from pathlib import Path
import sys

import a1_atlas_doctor as doctor
import a1_atlas_plan as binding

REGISTRY = Path(__file__).resolve().parents[1] / "config/identity/a1-persistence-registry.json"
IDENTITY = {
    "binding_contract": "config/identity/a1-atlas-binding.json",
    "custody_secret_name": "identity-staging-atlas-custody",
    "principal_purposes": ["runtime", "inventory", "backup"],
    "status": "declared-not-live-verified",
}


class RegistryBlocked(ValueError):
    pass


def validate(registry, contract, binding_contract):
    registered = doctor.registered_audiences(contract)
    binding.desired(binding_contract)
    if (not isinstance(registry, dict)
            or set(registry) != {"schema_version", "environment", "apply_enabled", "identity", "products"}
            or type(registry["schema_version"]) is not int or registry["schema_version"] != 1
            or registry["environment"] != "staging" or registry["apply_enabled"] is not False
            or registry["identity"] != IDENTITY):
        raise RegistryBlocked("invalid-registry-header")
    products = registry["products"]
    if not isinstance(products, dict) or set(products) != registered:
        raise RegistryBlocked("registry-audiences-mismatch")
    counts = {"unclassified": 0, "none-requested": 0, "dedicated-atlas-proposed": 0}
    entries = []
    for audience in sorted(registered):
        entry = products[audience]
        if not isinstance(entry, dict):
            raise RegistryBlocked("invalid-product-entry")
        mode = entry.get("mode")
        if mode in ("unclassified", "none-requested"):
            if set(entry) != {"mode"}:
                raise RegistryBlocked("unexpected-product-fields")
        elif mode == "dedicated-atlas-proposed":
            # Proposed names are deterministic; they are not adopted resource
            # IDs or proof of ownership. No custom secret URI or role override.
            slug = audience.replace("-", "_")
            if entry != {
                "mode": mode,
                "database": "shadowops_" + slug + "_staging",
                "runtime_secret_name": audience + "-staging-atlas-runtime",
                "backup_secret_name": audience + "-staging-atlas-backup",
            }:
                raise RegistryBlocked("invalid-dedicated-atlas-proposal")
            if entry["database"] == binding.DATABASE:
                raise RegistryBlocked("identity-database-collision")
        else:
            raise RegistryBlocked("unknown-persistence-mode")
        counts[mode] += 1
        entries.append({"audience": audience, "mode": mode})
    proposals = [v for v in products.values() if v["mode"] == "dedicated-atlas-proposed"]
    if len({v["database"] for v in proposals}) != len(proposals):
        raise RegistryBlocked("database-name-collision")
    secrets = [v[k] for v in proposals for k in ("runtime_secret_name", "backup_secret_name")]
    if len(set(secrets)) != len(secrets) or IDENTITY["custody_secret_name"] in secrets:
        raise RegistryBlocked("custody-name-collision")
    return {"schema_version": 1, "environment": "staging",
            "identity": "declared-not-live-verified", "product_counts": counts,
            "products": entries, "live_ownership_verified": False, "apply_admitted": False}


def main():
    if len(sys.argv) != 1:
        print("A1_PERSISTENCE_REGISTRY_BLOCKED unexpected-arguments", file=sys.stderr)
        return 2
    try:
        report = validate(doctor.decode(REGISTRY.read_bytes()),
                          doctor.decode(doctor.CONTRACT.read_bytes()),
                          doctor.decode(binding.MANIFEST.read_bytes()))
    except RegistryBlocked as exc:
        print("A1_PERSISTENCE_REGISTRY_BLOCKED " + str(exc), file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        print("A1_PERSISTENCE_REGISTRY_BLOCKED invalid-contract", file=sys.stderr)
        return 1
    print("A1_PERSISTENCE_REGISTRY_VALID " + json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
