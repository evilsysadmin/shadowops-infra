"""Read-only staging custody preflight for a registered game; no CLI or writes.

Callers must independently resolve the existing staging Vault and hold the
appropriate operator boundary. This does not authorize creation or activation.
"""
from functools import partial

import project_onboarding as onboarding
from project_registered_identity import ConsumerPolicy
from identity_staging_bundle import validate
from radar_identity_vault import SECRET_NAME, require, snapshot


def observe(sdk, config, vault, compartment, project, *, root=onboarding.ROOT):
    policy = ConsumerPolicy(project, root=root)
    client = sdk.vault.VaultsClient(config)
    reader = sdk.secrets.SecretsClient(config)
    rows = sdk.pagination.list_call_get_all_results(
        client.list_secrets, compartment, vault_id=vault, name=SECRET_NAME).data
    require(isinstance(rows, list) and len(rows) == 1 and rows[0].lifecycle_state == 'ACTIVE',
            'Unique existing active staging custody required')
    bundle, version, _ = snapshot(client, reader, rows[0].id, vault, compartment,
                                  validator=partial(validate, registered_root=root))
    return {'project': policy.project, 'status': 'present' if policy.audience in bundle['consumers'] else 'absent',
            'version': version, 'changed': False, 'activation': 'not-verified'}
