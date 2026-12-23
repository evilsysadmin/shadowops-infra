#!/usr/bin/env python3
"""Explicit staging Radar custody operator. No tunnel, DNS, host or service writes."""
import base64
from functools import partial
from pathlib import Path
import json
import os
import sys
import time

from identity_staging_bundle import validate, enable_cyberradar

SECRET_NAME = "identity-staging-operator-bundle"
AUDIENCE = "cyberradar"


class CustodyBlocked(ValueError):
    pass


class VaultReadLag(CustodyBlocked):
    """Same secret's CURRENT data plane is behind its metadata version."""
    pass


def require(ok, message):
    if not ok:
        raise CustodyBlocked(message)


def snapshot(client, reader, secret_id, vault, compartment, *, validator=validate):
    response = client.get_secret(secret_id)
    meta = response.data
    version = meta.current_version_number
    etag = response.headers.get("etag")
    require(meta.id == secret_id and meta.secret_name == SECRET_NAME
            and meta.vault_id == vault and meta.compartment_id == compartment
            and meta.lifecycle_state == "ACTIVE"
            and type(version) is int and version > 0
            and isinstance(etag, str) and bool(etag.strip()),
            "Existing active staging custody required")
    current = reader.get_secret_bundle(secret_id, stage="CURRENT").data
    require(current.secret_id == secret_id, "Current secret identity changed")
    if type(current.version_number) is int and 0 < current.version_number < version:
        raise VaultReadLag("Current secret version has not converged")
    require(current.version_number == version, "Current secret version changed")
    encoded = current.secret_bundle_content.content
    require(isinstance(encoded, str) and len(encoded) <= 32000, "Invalid bundle size")
    raw = base64.b64decode(encoded, validate=True)
    require(len(raw) <= 24000, "Invalid bundle size")
    bundle = json.loads(raw)
    validator(bundle)
    final = client.get_secret(secret_id)
    require(final.headers.get("etag") == etag and final.data.current_version_number == version
            and final.data.lifecycle_state == "ACTIVE", "Concurrent custody change")
    return bundle, version, etag


def operate(sdk, config, vault, compartment, mode="check", expected_version=None, sleep=time.sleep, *, registered_root=None):
    require(mode in ("check", "enable"), "Invalid operation")
    require((mode == "check" and expected_version is None) or
            (mode == "enable" and type(expected_version) is int and expected_version > 0),
            "Enable requires exact observed version")
    client = sdk.vault.VaultsClient(config)
    reader = sdk.secrets.SecretsClient(config)
    rows = sdk.pagination.list_call_get_all_results(
        client.list_secrets, compartment, vault_id=vault, name=SECRET_NAME).data
    require(len(rows) == 1 and rows[0].lifecycle_state == "ACTIVE",
            "Unique existing active custody required")
    secret_id = rows[0].id
    validator = partial(validate, registered_root=registered_root)
    old, version, etag = snapshot(client, reader, secret_id, vault, compartment, validator=validator)
    if mode == "check":
        return {"status": "present" if AUDIENCE in old["consumers"] else "absent",
                "version": version, "changed": False}
    require(version == expected_version, "Observed version is stale")
    if AUDIENCE in old["consumers"]:
        return {"status": "present", "version": version, "changed": False}
    new = enable_cyberradar(old, registered_root=registered_root)
    stored_version = commit_candidate(sdk, client, reader, secret_id, vault, compartment,
                                      new, version=version, etag=etag, validator=validator, sleep=sleep)
    return {"status": "present", "version": stored_version, "changed": True}


def commit_candidate(sdk, client, reader, secret_id, vault, compartment, new, *,
                     version, etag, validator=validate, sleep=time.sleep):
    """Shared conditional custody write; caller holds authority and observed snapshot.

    Validate before the single write. Never retry an uncertain mutation and
    accept completion only after a stable, strictly newer exact readback.
    """
    require(type(version) is int and version > 0 and isinstance(etag, str) and bool(etag.strip()),
            "Exact observed custody version required")
    validator(new)
    content = sdk.vault.models.Base64SecretContentDetails(
        content_type="BASE64", stage="CURRENT",
        content=base64.b64encode(json.dumps(new).encode()).decode())
    # CAS, no automatic retry of mutations. A lost response requires fresh check.
    client.update_secret(secret_id, sdk.vault.models.UpdateSecretDetails(secret_content=content),
                         if_match=etag, retry_strategy=sdk.retry.NoneRetryStrategy())
    for _ in range(90):
        current = client.get_secret(secret_id).data
        if current.lifecycle_state == "ACTIVE" and current.current_version_number != version:
            try:
                stored, stored_version, _ = snapshot(client, reader, secret_id, vault, compartment, validator=validator)
            except VaultReadLag:
                # The CAS already happened. Retry ONLY the observation of the
                # same secret when metadata is ahead of CURRENT. No retries
                # on wrong identity, concurrent change, or mismatched bytes.
                sleep(2)
                continue
            require(stored == new and stored_version > version, "Custody readback mismatch")
            return stored_version
        if current.lifecycle_state not in ("ACTIVE", "UPDATING"):
            raise CustodyBlocked("Unexpected custody state; inspect before retry")
        sleep(2)
    raise CustodyBlocked("Update not verified; inspect before retry")


def main(argv):
    try:
        require(argv == ["check"] or (len(argv) == 2 and argv[0] == "enable"
                and argv[1].isascii() and argv[1].isdigit() and len(argv[1]) <= 10),
                "Usage: radar_identity_vault.py check | enable OBSERVED_VERSION")
        import oci
        from oci_control_plane import config_from_env, resolve_existing_host
        from chronicles_api_provision import resolve_vault
        config = config_from_env(oci, os.environ)
        compartment, _ = resolve_existing_host(oci, config)
        vault, _, _ = resolve_vault(oci, config, compartment)
        print(json.dumps(operate(oci, config, vault, compartment, argv[0],
                                 int(argv[1]) if len(argv) == 2 else None,
                                 registered_root=Path(__file__).resolve().parents[1])))
        return 0
    except Exception as exc:
        # Do not emit SDK responses, private identifiers or credential material.
        print("RADAR_CUSTODY_BLOCKED type=" + type(exc).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
