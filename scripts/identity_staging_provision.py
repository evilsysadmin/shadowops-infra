#!/usr/bin/env python3
"""Provision only the isolated Identity staging tunnel, DNS and operator Vault secret."""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
import json
import os
import urllib.parse

from chronicles_api_provision import validate_tunnel_plan, validate_tunnel_dns
from chronicles_api_provision import Cloudflare, ProvisionError, UUID_RE, resolve_vault
from identity_staging_bundle import LEGACY_CONSUMERS, HOST, BundleError, generate, validate, enable_football, enable_pawn_action, enable_snooker, enable_staradvs, enable_bridgesquad, enable_tactical, enable_admin_inventory
from oci_control_plane import config_from_env, resolve_existing_host
from radar_identity_vault import snapshot, commit_candidate

TUNNEL_NAME = 'identity-staging'
SECRET_NAME = 'identity-staging-operator-bundle'
ZONE = 'shadowops.dpdns.org'


def desired_ingress() -> dict:
    # caPool and originServerName authenticate our private TLS origin.
    # https://developers.cloudflare.com/tunnel/reference/origin-parameters/
    return {'config': {'ingress': [
        {'hostname': HOST, 'service': 'https://identity:9443', 'originRequest': {
            'httpHostHeader': HOST, 'originServerName': HOST,
            'caPool': '/run/identity/ca.pem', 'noTLSVerify': False, 'connectTimeout': 10}},
        {'service': 'http_status:404'},
    ]}}


def ensure_tunnel(cf):
    rows = cf.call('GET', f'/accounts/{cf.account}/cfd_tunnel?' +
                   urllib.parse.urlencode({'name': TUNNEL_NAME, 'is_deleted': 'false'}))
    rows = [r for r in rows or [] if r.get('name') == TUNNEL_NAME]
    if len(rows) > 1:
        raise ProvisionError('Duplicate Identity staging tunnels')
    tunnel = rows[0] if rows else cf.call('POST', f'/accounts/{cf.account}/cfd_tunnel',
                                         {'name': TUNNEL_NAME, 'config_src': 'cloudflare'})
    if tunnel.get('config_src') != 'cloudflare' or not UUID_RE.fullmatch(tunnel.get('id', '')):
        raise ProvisionError('Identity tunnel ownership mismatch')
    return tunnel['id']


def dns_plan(cf, tunnel_id):
    zones = cf.call('GET', '/zones?' + urllib.parse.urlencode({'name': ZONE, 'account.id': cf.account}))
    if not isinstance(zones, list) or len(zones) != 1:
        raise ProvisionError('Expected one ShadowOps zone')
    zone = zones[0]['id']
    rows = cf.call('GET', f'/zones/{zone}/dns_records?' + urllib.parse.urlencode({'name': HOST})) or []
    target = tunnel_id + '.cfargotunnel.com'
    if len(rows) > 1 or (rows and (rows[0].get('type') != 'CNAME' or rows[0].get('content') != target or rows[0].get('proxied') is not True)):
        raise ProvisionError('Identity hostname belongs to another target')
    return zone, target, bool(rows)


@dataclass(frozen=True)
class ExistingCustody:
    secret_id: str = field(repr=False)
    bundle: dict = field(repr=False)
    version: int
    etag: str = field(repr=False)


def load_existing(sdk, config, vault_id, compartment, *, registered_root=None):
    client = sdk.vault.VaultsClient(config)
    metadata = sdk.pagination.list_call_get_all_results(
        client.list_secrets, compartment, vault_id=vault_id, name=SECRET_NAME).data
    # Inaccessible/pending/deleted custody is not permission to replace keys.
    if not isinstance(metadata, list):
        raise ProvisionError('Identity custody inventory unavailable')
    if not metadata:
        return None
    if len(metadata) != 1 or str(metadata[0].lifecycle_state).upper() != 'ACTIVE':
        raise ProvisionError('Identity custody requires operator review')
    try:
        secret_id = metadata[0].id
        value, version, etag = snapshot(
            client, sdk.secrets.SecretsClient(config), secret_id, vault_id, compartment,
            validator=partial(validate, registered_root=registered_root))
        return ExistingCustody(secret_id, value, version, etag)
    except Exception:
        # Never disclose SDK errors or regenerate after an ambiguous read.
        raise ProvisionError('Existing Identity custody unavailable; no regeneration allowed') from None


def read_consumer_proof(sdk, env, audience, *, root=Path(__file__).resolve().parents[1]):
    """Read only one existing staging consumer proof, never create or rotate custody.

    Legacy names retain their fixed authority; additional audiences require a
    reviewed registered descriptor. Both use the same versioned Vault reader.
    """
    if not isinstance(audience, str):
        raise ProvisionError("Invalid staging consumer")
    if audience not in LEGACY_CONSUMERS:
        from project_registered_identity import ConsumerPolicy
        ConsumerPolicy(audience, root=root)
    config = config_from_env(sdk, env)
    compartment, _ = resolve_existing_host(sdk, config)
    vault, _, observed_compartment = resolve_vault(sdk, config, compartment)
    if observed_compartment != compartment:
        raise ProvisionError("Staging Vault scope changed")
    existing = load_existing(sdk, config, vault, compartment, registered_root=root)
    if existing is None:
        return None
    return existing.bundle["consumers"].get(audience)


def store(sdk, config, compartment, vault, key, bundle, *, existing=None, registered_root=None):
    validator = partial(validate, registered_root=registered_root)
    validator(bundle)
    client = sdk.vault.VaultsClient(config)
    rows = sdk.pagination.list_call_get_all_results(client.list_secrets, compartment,
                                                   vault_id=vault, name=SECRET_NAME).data
    if not isinstance(rows, list):
        raise ProvisionError('Identity custody inventory unavailable')
    if existing is not None:
        if (not isinstance(existing, ExistingCustody) or len(rows) != 1
                or rows[0].id != existing.secret_id or rows[0].lifecycle_state != 'ACTIVE'):
            raise ProvisionError('Identity custody changed; inspect before retry')
        commit_candidate(sdk, client, sdk.secrets.SecretsClient(config), existing.secret_id,
                         vault, compartment, bundle, version=existing.version, etag=existing.etag,
                         validator=validator)
        return
    if rows:
        raise ProvisionError('Identity custody appeared; inspect before retry')
    operations = sdk.vault.VaultsClientCompositeOperations(client)
    content = sdk.vault.models.Base64SecretContentDetails(content_type='BASE64', stage='CURRENT',
        content=base64.b64encode(json.dumps(bundle).encode()).decode())
    wait = {'wait_for_states': ['ACTIVE'], 'waiter_kwargs': {'max_interval_seconds': 5, 'max_wait_seconds': 300}}
    operations.create_secret_and_wait_for_state(sdk.vault.models.CreateSecretDetails(
        compartment_id=compartment, vault_id=vault, key_id=key, secret_name=SECRET_NAME,
        description='Independent Identity staging operator custody; never mount the full bundle in a service',
        freeform_tags={'application': 'shadowops-identity', 'environment': 'staging', 'managed-by': 'shadowops-infra'},
        secret_content=content), **wait)


def provision(sdk, env, cf, *, registered_root=None):
    validate_tunnel_plan(desired_ingress())
    validate_tunnel_dns(HOST)
    mode = env.get('IDENTITY_STAGING_CKA', 'preserve')
    if mode != 'preserve':
        raise ProvisionError('Invalid CKA consumer opt-in')
    football = env.get('IDENTITY_STAGING_FOOTBALL', 'preserve')
    if football not in {'preserve', 'enable'}:
        raise ProvisionError('Invalid Football consumer opt-in')
    pawn_action = env.get('IDENTITY_STAGING_PAWN_ACTION', 'preserve')
    if pawn_action not in {'preserve', 'enable'}:
        raise ProvisionError('Invalid Pawn Action consumer opt-in')
    snooker = env.get('IDENTITY_STAGING_SNOOKER', 'preserve')
    if snooker not in {'preserve', 'enable'}:
        raise ProvisionError('Invalid Snooker consumer opt-in')
    staradvs = env.get('IDENTITY_STAGING_STARADVS', 'preserve')
    if staradvs not in {'preserve', 'enable'}:
        raise ProvisionError('Invalid Star Adventures consumer opt-in')
    bridgesquad = env.get('IDENTITY_STAGING_BRIDGESQUAD', 'preserve')
    if bridgesquad not in {'preserve', 'enable'}:
        raise ProvisionError('Invalid Bridge Squad consumer opt-in')
    tactical = env.get('IDENTITY_STAGING_TACTICAL', 'preserve')
    if tactical not in {'preserve', 'enable'}:
        raise ProvisionError('Invalid Tactical consumer opt-in')
    admin_inventory=env.get('IDENTITY_STAGING_ADMIN_INVENTORY','preserve')
    if admin_inventory not in {'preserve','enable'}:
        raise ProvisionError('Invalid administrative inventory opt-in')
    config = config_from_env(sdk, env)
    compartment, _ = resolve_existing_host(sdk, config)
    vault, key, _ = resolve_vault(sdk, config, compartment)
    existing = load_existing(sdk, config, vault, compartment, registered_root=registered_root)
    # Fail before tunnel/DNS mutation on invalid custody.
    tunnel = ensure_tunnel(cf)
    zone, target, dns_exists = dns_plan(cf, tunnel)
    token = cf.call('GET', f'/accounts/{cf.account}/cfd_tunnel/{tunnel}/token')
    bundle = dict(existing.bundle) if existing is not None else generate(token)
    bundle['tunnel_token'] = token
    if football == 'enable':
        bundle = enable_football(bundle, registered_root=registered_root)
    if pawn_action == 'enable':
        bundle = enable_pawn_action(bundle, registered_root=registered_root)
    if snooker == 'enable':
        bundle = enable_snooker(bundle, registered_root=registered_root)
    if staradvs == 'enable':
        bundle = enable_staradvs(bundle, registered_root=registered_root)
    if bridgesquad == 'enable':
        bundle = enable_bridgesquad(bundle, registered_root=registered_root)
    if tactical == 'enable':
        bundle = enable_tactical(bundle, registered_root=registered_root)
    if admin_inventory == 'enable':
        bundle = enable_admin_inventory(bundle, registered_root=registered_root)
    validate(bundle, registered_root=registered_root)
    if existing is None or bundle != existing.bundle:
        store(sdk, config, compartment, vault, key, bundle, existing=existing,
              registered_root=registered_root)
    cf.call('PUT', f'/accounts/{cf.account}/cfd_tunnel/{tunnel}/configurations', desired_ingress())
    if not dns_exists:
        cf.call('POST', f'/zones/{zone}/dns_records', {'type': 'CNAME', 'name': HOST, 'content': target,
            'proxied': True, 'comment': 'Isolated Identity staging, managed by shadowops-infra'})
    return 'IDENTITY_STAGING_PROVISIONED custody=preserved' if existing else 'IDENTITY_STAGING_PROVISIONED custody=created'


def main():
    try:
        import oci
        print(provision(oci, os.environ, Cloudflare(os.environ),
                        registered_root=Path(__file__).resolve().parents[1]))
    except Exception as exc:
        # SDK and TLS diagnostics may contain credentials or identifiers.
        print('IDENTITY_STAGING_PROVISION_BLOCKED type=' + type(exc).__name__)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
