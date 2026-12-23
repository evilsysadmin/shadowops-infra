"""Shared Atlas transition orchestration. No direct host I/O or authority.

The authorized host adapter supplies fixed release-policy callbacks and holds the
shared lock throughout. This module does not install or start an operator.
"""
from copy import deepcopy


class ActivationBlocked(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise ActivationBlocked(message)


def activate_consumer(previous, candidate, *, active, vault_service, journal,
                   check_pair, candidate_config, callbacks_for, validate_compose, guarded_release,
                   restore_ready, custody_ready, image_admitted, observe, public_sha,
                   load_config, stage_config, compose_config, preflight,
                   callbacks_ready, activate):
    """Preflight then transition with exact rollback checks.

    All inputs and returned evidence are from a trusted locked host adapter,
    not user-supplied receipts. No secrets are returned. Stage_config must be
    creation-only and enforce private ownership/mode; load_config revalidates
    private custody on every read. Restore and image callbacks must verify
    actual evidence, not merely return configuration flags.
    """
    previous, candidate = deepcopy(previous), deepcopy(candidate)
    active, vault_service = deepcopy(active), deepcopy(vault_service)
    check_pair(previous, candidate)
    require(not journal.path.exists() and not journal.path.is_symlink(), "Pending Atlas transition")
    wanted = candidate_config(active, vault_service)
    old_callbacks, new_callbacks = callbacks_for(active), callbacks_for(wanted)
    require(restore_ready() is True, "Recent matching restore evidence required")
    for item in (previous, candidate):
        require(image_admitted(deepcopy(item)) is True, "Image provenance not admitted")
        validate_compose(compose_config(deepcopy(item)), item)

    def verified(item, config, callbacks):
        return (observe() == item and public_sha() == item["source_sha"]
                and load_config(item["config"]) == config
                and callbacks_ready(dict(callbacks)) is True)

    require(verified(previous, active, old_callbacks), "Existing release not proven")
    stage_config(candidate["config"], deepcopy(wanted))
    require(load_config(candidate["config"]) == wanted, "Candidate custody differs")
    for item in (previous, candidate):
        require(preflight(deepcopy(item)) is True, "Connectivity preflight not proven")
    # Re-check after staging/preflight before creating a pending transition.
    require(verified(previous, active, old_callbacks)
            and load_config(candidate["config"]) == wanted, "Release custody changed")
    require(restore_ready() is True, "Restore evidence no longer valid")
    require(custody_ready() is True, "Vault custody changed before transition")

    def verify(item):
        if item == previous:
            return verified(item, active, old_callbacks)
        return verified(item, wanted, new_callbacks)

    guarded_release(previous, candidate, journal=journal, activate=activate, verify=verify)
    return {"source_sha": candidate["source_sha"], "digest": candidate["digest"],
            "consumer_count": len(new_callbacks)}
