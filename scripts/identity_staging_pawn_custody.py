#!/usr/bin/env python3
"""Reconcile only Pawn Action's independent staging Identity Vault proof."""
from functools import partial
from pathlib import Path
import json
import os
import sys
import time

from identity_staging_bundle import enable_pawn_action, validate
from radar_identity_vault import SECRET_NAME, CustodyBlocked, require, snapshot, commit_candidate


def reconcile(sdk, config, vault, compartment, *, sleep=time.sleep, registered_root=None):
    client = sdk.vault.VaultsClient(config)
    reader = sdk.secrets.SecretsClient(config)
    rows = sdk.pagination.list_call_get_all_results(
        client.list_secrets, compartment, vault_id=vault, name=SECRET_NAME).data
    require(isinstance(rows, list) and len(rows) == 1 and rows[0].lifecycle_state == "ACTIVE",
            "Unique existing active staging custody required")
    secret_id = rows[0].id
    validator = partial(validate, registered_root=registered_root)
    old, version, etag = snapshot(client, reader, secret_id, vault, compartment, validator=validator)
    if "pawn-action" in old["consumers"]:
        return {"status": "present", "changed": False}
    new = enable_pawn_action(old, registered_root=registered_root)
    commit_candidate(sdk, client, reader, secret_id, vault, compartment,
                     new, version=version, etag=etag, validator=validator, sleep=sleep)
    return {"status": "present", "changed": True}


def main(argv):
    try:
        require(argv == ["reconcile"], "Fixed reconciliation required")
        import oci
        from oci_control_plane import config_from_env, resolve_existing_host
        from chronicles_api_provision import resolve_vault
        config = config_from_env(oci, os.environ)
        compartment, _ = resolve_existing_host(oci, config)
        vault, _, _ = resolve_vault(oci, config, compartment)
        result = reconcile(oci, config, vault, compartment,
                           registered_root=Path(__file__).resolve().parents[1])
        print("PAWN_ACTION_CUSTODY_VERIFIED " + json.dumps(result, sort_keys=True))
        return 0
    except Exception as exc:
        # Never render SDK error text, Vault IDs, or secret contents.
        print("PAWN_ACTION_CUSTODY_BLOCKED type=" + type(exc).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
