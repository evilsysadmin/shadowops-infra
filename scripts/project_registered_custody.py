"""Registered staging custody primitives; no CLI or direct operator entrypoint.

Callers must independently resolve the existing staging Vault and hold the
appropriate operator boundary. This does not authorize creation or activation.
"""
from functools import partial
import base64
import json
import time

import project_onboarding as onboarding
from project_registered_identity import ConsumerPolicy
from identity_staging_bundle import validate, registered_candidate
from radar_identity_vault import SECRET_NAME, CustodyBlocked, require, snapshot


def _read(sdk, config, vault, compartment, *, root):
    client = sdk.vault.VaultsClient(config)
    reader = sdk.secrets.SecretsClient(config)
    rows = sdk.pagination.list_call_get_all_results(
        client.list_secrets, compartment, vault_id=vault, name=SECRET_NAME).data
    require(isinstance(rows, list) and len(rows) == 1 and rows[0].lifecycle_state == 'ACTIVE',
            'Unique existing active staging custody required')
    secret_id = rows[0].id
    bundle, version, etag = snapshot(client, reader, secret_id, vault, compartment,
                                     validator=partial(validate, registered_root=root))
    return client, reader, secret_id, bundle, version, etag


def observe(sdk, config, vault, compartment, project, *, root=onboarding.ROOT):
    policy = ConsumerPolicy(project, root=root)
    _, _, _, bundle, version, _ = _read(sdk, config, vault, compartment, root=root)
    return {'project': policy.project, 'status': 'present' if policy.audience in bundle['consumers'] else 'absent',
            'version': version, 'changed': False, 'activation': 'not-verified'}


def reconcile(sdk, config, vault, compartment, project, *, readers_compatible,
              root=onboarding.ROOT, sleep=time.sleep):
    """One CAS at most after a trusted adapter proves all active readers compatible.

    The caller must enforce staging Vault identity, serialize with existing
    custody operations and provide the compatibility check. There is deliberately
    no exposed CLI or workflow until that check and rollout exist.
    """
    policy = ConsumerPolicy(project, root=root)
    client, reader, secret_id, old, version, etag = _read(sdk, config, vault, compartment, root=root)
    if policy.audience in old['consumers']:
        return {'project': policy.project, 'status': 'present', 'version': version,
                'changed': False, 'activation': 'not-verified'}
    require(callable(readers_compatible) and readers_compatible() is True,
            'Staging custody reader compatibility not verified')
    new = registered_candidate(old, project, root=root)
    content = sdk.vault.models.Base64SecretContentDetails(
        content_type='BASE64', stage='CURRENT', content=base64.b64encode(json.dumps(new).encode()).decode())
    client.update_secret(secret_id, sdk.vault.models.UpdateSecretDetails(secret_content=content),
                         if_match=etag, retry_strategy=sdk.retry.NoneRetryStrategy())
    for _ in range(30):
        current = client.get_secret(secret_id).data
        if current.lifecycle_state == 'ACTIVE' and current.current_version_number != version:
            stored, stored_version, _ = snapshot(client, reader, secret_id, vault, compartment,
                                                validator=partial(validate, registered_root=root))
            require(stored == new and stored_version > version, 'Custody readback mismatch')
            return {'project': policy.project, 'status': 'present', 'version': stored_version,
                    'changed': True, 'activation': 'not-verified'}
        if current.lifecycle_state not in ('ACTIVE', 'UPDATING'):
            raise CustodyBlocked('Unexpected custody state; inspect before retry')
        sleep(2)
    raise CustodyBlocked('Update not verified; inspect before retry')
