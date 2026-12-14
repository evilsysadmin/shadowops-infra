#!/usr/bin/env python3
"""Read-only, local Atlas config doctor. Never emits private config values.

Checks the host file named by the observed bind, not the live Mongo server
or the bytes held by a container after an out-of-band inode replacement.
No network, Vault, Docker exec, secret writes, or deployment.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys

import a1_atlas_binding_inventory as inventory
from identity_staging_atlas import DATABASE, _connection, AtlasConfigurationError
from identity_staging_atlas_consumer_config import _consumers, ConsumerConfigBlocked

CONTRACT = Path(__file__).resolve().parents[1] / "config/identity/platform-contract.json"
MAX_BYTES = 131072


class DoctorBlocked(ValueError):
    pass


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DoctorBlocked("duplicate-json-key")
        result[key] = value
    return result


def decode(raw):
    try:
        value = json.loads(raw, object_pairs_hook=strict_object)
    except (ValueError, UnicodeError, RecursionError):
        raise DoctorBlocked("invalid-json") from None
    if not isinstance(value, dict):
        raise DoctorBlocked("invalid-json-object")
    return value


def registered_audiences(contract):
    try:
        staging = contract["environments"]["staging"]
        production = contract["environments"]["production"]
        if (staging["database"] != DATABASE or production["database"] == DATABASE
                or contract["shared_user_database"] is not False):
            raise DoctorBlocked("invalid-environment-contract")
        values = [item["audience"] for item in staging["consumers"]]
        if (not all(isinstance(v, str) and v for v in values)
                or len(set(values)) != len(values) or "chronicles" not in values):
            raise DoctorBlocked("invalid-consumer-contract")
        return frozenset(values)
    except (KeyError, TypeError):
        raise DoctorBlocked("invalid-environment-contract") from None


def audit_config(config, registered):
    if config.get("environment") != "staging":
        raise DoctorBlocked("wrong-config-environment")
    if (config.get("mongo_privilege_mode") != "database-scoped"
            or config.get("mongo_ca_pem") != ""):
        raise DoctorBlocked("wrong-atlas-config-policy")
    try:
        app_host, app_user = _connection(config.get("mongo_uri"))
        inv_host, inv_user = _connection(config.get("admin_inventory_mongo_uri"))
        consumers = _consumers(config, registered)
    except (AtlasConfigurationError, ConsumerConfigBlocked):
        raise DoctorBlocked("invalid-atlas-or-consumer-custody") from None
    if app_host != inv_host or app_user == inv_user:
        raise DoctorBlocked("atlas-principal-isolation-mismatch")
    # Only public, contract-registered audience identifiers leave this function.
    # A configured audience is NOT proof that any consumer is activated.
    return {
        "configured_database": DATABASE,
        "distinct_configured_principals": True,
        "same_configured_cluster": True,
        "configured_audiences": sorted(consumers),
        "database_binding_verified": False,
        "atlas_permissions_verified": False,
        "consumer_readiness_verified": False,
    }


def read_private(path):
    # Fixed allowlisted path under root-owned, non-writable directories.
    if str(path) not in inventory.KNOWN:
        raise DoctorBlocked("unknown-config-path")
    for parent in path.parents:
        meta = parent.lstat()
        if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0
                or meta.st_mode & 0o022):
            raise DoctorBlocked("untrusted-config-directory")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 65532
                or before.st_mode & 0o077 or before.st_size > MAX_BYTES):
            raise DoctorBlocked("untrusted-private-config")
        raw = stream.read(MAX_BYTES + 1)
        after = os.fstat(stream.fileno())
        current = path.lstat()
        def identity(meta):
            return (meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns,
                    meta.st_ctime_ns, meta.st_uid, meta.st_mode)
        if (len(raw) > MAX_BYTES or identity(before) != identity(after)
                or identity(after) != identity(current)):
            raise DoctorBlocked("private-config-changed-during-read")
    return decode(raw)


def diagnose(observe, load, registered):
    first = observe()
    reverse = {label: path for path, label in inventory.KNOWN.items()}
    path = reverse.get(first.get("binding"))
    if not path or first["binding"] == "local-policy-path":
        raise DoctorBlocked("atlas-mount-not-observed")
    report = audit_config(load(Path(path)), registered)
    if observe() != first:
        raise DoctorBlocked("binding-changed-during-observation")
    return {
        **first, **report,
        "host_config_policy_verified": True,
        "mounted_file_contents_verified": False,
        "canonical_migration_verified": False,
        "apply_admitted": False,
    }


def main():
    if len(sys.argv) != 1 or os.geteuid() != 0:
        print("A1_ATLAS_DOCTOR_BLOCKED root-local-no-arguments-required", file=sys.stderr)
        return 2
    try:
        registered = registered_audiences(decode(CONTRACT.read_bytes()))
        result = diagnose(inventory.census, read_private, registered)
    except DoctorBlocked as exc:
        print("A1_ATLAS_DOCTOR_BLOCKED " + str(exc), file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        # Never echo exception details from Docker, private config or host paths.
        print("A1_ATLAS_DOCTOR_BLOCKED observation-unavailable", file=sys.stderr)
        return 1
    print("A1_ATLAS_DOCTOR_OBSERVED " + json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
