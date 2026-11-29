"""Radar activation orchestration contract; no direct I/O, secrets or authority.

Privileged integration must hold the shared Atlas lock across this entire
operation, independently authenticate image provenance, and supply reviewed
fixed callbacks. Nothing here installs or starts an operator.
"""
from copy import deepcopy

from identity_staging_atlas_cyberradar_config import candidate_config
from radar_atlas_release_pair import check_pair, guarded_release, validate_compose

ORIGINS = {
    "chess-studio": "chess-studio", "chronicles": "chronicles",
    "cka-simulator": "cka", "football": "football", "pawn-action": "pawnaction",
    "snooker": "snooker", "staradvs": "staradvs", "bridgesquad": "bridgesquad",
    "cyberradar": "cyberradar",
}


class ActivationBlocked(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise ActivationBlocked(message)


def callbacks_for(config):
    consumers = config.get("consumers")
    require(isinstance(consumers, dict) and bool(consumers)
            and set(consumers) <= set(ORIGINS), "Unknown consumer")
    return {app: "https://staging." + ORIGINS[app] + ".shadowops.dpdns.org/?shadowops=central"
            for app in sorted(consumers)}


def activate_radar(previous, candidate, *, active, vault_service, journal,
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
