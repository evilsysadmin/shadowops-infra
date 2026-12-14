#!/usr/bin/env python3
"""Read-only effective Mongo grants for the observed staging host config.

No new principals, writes, Atlas admin API, or container changes. This checks
fresh connections using the host file, not the running process's retained
credentials or the mounted inode. Never emit raw Mongo replies or exceptions.
"""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import sys

import a1_atlas_binding_inventory as inventory
import a1_atlas_doctor as doctor
from a1_atlas_plan import encoded
from identity_staging_atlas import DATABASE, _connection


class AuditBlocked(ValueError):
    pass


def validate_status(reply, expected_user):
    """Match the existing database-scoped policy, not collection-level RBAC."""
    try:
        info = reply["authInfo"]
        users = info["authenticatedUsers"]
        roles = info["authenticatedUserRoles"]
        grants = info["authenticatedUserPrivileges"]
        if (users != [{"user": expected_user, "db": "admin"}]
                or roles != [{"role": "readWrite", "db": DATABASE}]
                or not isinstance(grants, list) or not grants):
            raise AuditBlocked("unexpected-effective-principal-or-role")
        for grant in grants:
            resource = grant["resource"]
            actions = grant["actions"]
            if (not isinstance(resource, dict)
                    or set(resource) - {"db", "collection", "anyResource", "cluster"}
                    or resource.get("db") != DATABASE
                    or resource.get("anyResource", False) is not False
                    or resource.get("cluster", False) is not False
                    or not isinstance(resource.get("collection", ""), str)
                    or not isinstance(actions, list) or not actions
                    or not all(isinstance(a, str) and a for a in actions)):
                raise AuditBlocked("unexpected-effective-resource")
    except (KeyError, TypeError, AttributeError):
        raise AuditBlocked("invalid-effective-grants-response") from None
    return True


def query(uri):
    # The existing host's OCI venv must supply PyMongo + DNS support.
    # No secrets in command arguments, process env, logging or output.
    try:
        from pymongo import MongoClient
        import dns.resolver  # Required for Atlas mongodb+srv URIs.
    except ImportError:
        raise AuditBlocked("driver-dependencies-missing") from None
    with MongoClient(uri, connect=False, serverSelectionTimeoutMS=8000,
                     connectTimeoutMS=5000, socketTimeoutMS=5000,
                     timeoutMS=10000, maxPoolSize=1, retryReads=False) as client:
        return client.admin.command("connectionStatus", showPrivileges=True)


def audit(observe, load, registered, inspect=query):
    first = observe()
    reverse = {label: path for path, label in inventory.KNOWN.items()}
    path = reverse.get(first.get("binding"))
    if not path or first["binding"] == "local-policy-path":
        raise AuditBlocked("atlas-binding-not-observed")
    active = load(Path(path))
    report = doctor.audit_config(active, registered)
    snapshot = encoded(active)
    for field in ("mongo_uri", "admin_inventory_mongo_uri"):
        uri = active[field]
        _, username = _connection(uri)
        try:
            response = inspect(uri)
        except AuditBlocked as exc:
            if str(exc) == "driver-dependencies-missing":
                raise AuditBlocked("driver-dependencies-missing") from None
            raise AuditBlocked("effective-grants-query-failed") from None
        except Exception:
            raise AuditBlocked("effective-grants-query-failed") from None
        validate_status(response, username)
    if encoded(load(Path(path))) != snapshot or observe() != first:
        raise AuditBlocked("binding-or-config-changed-during-audit")
    return {
        **first, **report,
        "host_config_policy_verified": True,
        "host_config_runtime_grants_verified": True,
        "host_config_inventory_grants_verified": True,
        "effective_role_policy": "readWrite-on-staging-database-only",
        "collection_least_privilege_verified": False,
        "mounted_file_contents_verified": False,
        "database_binding_verified": False,
        "atlas_permissions_verified": False,
        "consumer_readiness_verified": False,
        "canonical_migration_verified": False,
        "apply_admitted": False,
    }


def main():
    if len(sys.argv) != 1 or os.geteuid() != 0:
        print("A1_ATLAS_GRANTS_BLOCKED root-local-no-arguments-required", file=sys.stderr)
        return 2
    # Avoid any driver/debug logging in this standalone operator process.
    logging.disable(logging.CRITICAL)
    try:
        registered = doctor.registered_audiences(doctor.decode(doctor.CONTRACT.read_bytes()))
        result = audit(inventory.census, doctor.read_private, registered)
    except AuditBlocked as exc:
        print("A1_ATLAS_GRANTS_BLOCKED " + str(exc), file=sys.stderr)
        return 1
    except Exception:
        print("A1_ATLAS_GRANTS_BLOCKED observation-unavailable", file=sys.stderr)
        return 1
    print("A1_ATLAS_GRANTS_OBSERVED " + json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
