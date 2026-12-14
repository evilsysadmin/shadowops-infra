#!/usr/bin/env python3
"""Reconcile only Pawn Action's independent staging Identity Vault proof."""
import base64
import json
import os
import sys
import time

from identity_staging_bundle import enable_pawn_action
from radar_identity_vault import SECRET_NAME, CustodyBlocked, require, snapshot


def reconcile(sdk, config, vault, compartment, *, sleep=time.sleep):
    client = sdk.vault.VaultsClient(config)
    reader = sdk.secrets.SecretsClient(config)
    rows = sdk.pagination.list_call_get_all_results(
        client.list_secrets, compartment, vault_id=vault, name=SECRET_NAME).data
    require(isinstance(rows, list) and len(rows) == 1 and rows[0].lifecycle_state == "ACTIVE",
            "Unique existing active staging custody required")
    secret_id = rows[0].id
    old, version, etag = snapshot(client, reader, secret_id, vault, compartment)
    if "pawn-action" in old["consumers"]:
        return {"status": "present", "changed": False}
    new = enable_pawn_action(old)
    content = sdk.vault.models.Base64SecretContentDetails(
        content_type="BASE64", stage="CURRENT",
        content=base64.b64encode(json.dumps(new).encode()).decode())
    # One conditional write, with SDK retries disabled. Never log the bundle.
    client.update_secret(secret_id, sdk.vault.models.UpdateSecretDetails(secret_content=content),
                         if_match=etag, retry_strategy=sdk.retry.NoneRetryStrategy())
    for _ in range(30):
        current = client.get_secret(secret_id).data
        if current.lifecycle_state == "ACTIVE" and current.current_version_number != version:
            stored, stored_version, _ = snapshot(client, reader, secret_id, vault, compartment)
            require(stored == new and stored_version > version, "Custody readback mismatch")
            return {"status": "present", "changed": True}
        if current.lifecycle_state not in ("ACTIVE", "UPDATING"):
            raise CustodyBlocked("Unexpected custody state; inspect before retry")
        sleep(2)
    raise CustodyBlocked("Update not verified; inspect before retry")


def main(argv):
    try:
        require(argv == ["reconcile"], "Fixed reconciliation required")
        import oci
        from oci_control_plane import config_from_env, resolve_existing_host
        from chronicles_api_provision import resolve_vault
        config = config_from_env(oci, os.environ)
        compartment, _ = resolve_existing_host(oci, config)
        vault, _, _ = resolve_vault(oci, config, compartment)
        result = reconcile(oci, config, vault, compartment)
        print("PAWN_ACTION_CUSTODY_VERIFIED " + json.dumps(result, sort_keys=True))
        return 0
    except Exception as exc:
        # Never render SDK error text, Vault IDs, or secret contents.
        print("PAWN_ACTION_CUSTODY_BLOCKED type=" + type(exc).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
