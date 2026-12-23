"""Radar activation orchestration contract; no direct I/O, secrets or authority.

Privileged integration must hold the shared Atlas lock across this entire
operation, independently authenticate image provenance, and supply reviewed
fixed callbacks. Nothing here installs or starts an operator.
"""
from identity_staging_atlas_activation import activate_consumer, ActivationBlocked, require

from identity_staging_atlas_cyberradar_config import candidate_config
from radar_atlas_release_pair import check_pair, guarded_release, validate_compose

ORIGINS = {
    "chess-studio": "chess-studio", "chronicles": "chronicles",
    "cka-simulator": "cka", "football": "football", "pawn-action": "pawnaction",
    "snooker": "snooker", "staradvs": "staradvs", "bridgesquad": "bridgesquad",
    "cyberradar": "cyberradar",
}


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
    """Compatibility entrypoint: preserve the reviewed Radar policy."""
    return activate_consumer(
        previous, candidate, active=active, vault_service=vault_service, journal=journal,
        check_pair=check_pair, candidate_config=candidate_config, callbacks_for=callbacks_for,
        validate_compose=validate_compose, guarded_release=guarded_release,
        restore_ready=restore_ready, custody_ready=custody_ready,
        image_admitted=image_admitted, observe=observe, public_sha=public_sha,
        load_config=load_config, stage_config=stage_config, compose_config=compose_config,
        preflight=preflight, callbacks_ready=callbacks_ready, activate=activate)
