"""Radar compatibility policy over the shared staging candidate derivation."""
from identity_staging_atlas_consumer_config import (
    candidate_config as derive_candidate, ConsumerConfigBlocked, DATABASE_FIELDS, PROOF,
)

AUDIENCE = "cyberradar"
KNOWN = frozenset({"chess-studio", "chronicles", "cka-simulator", "football",
                   "pawn-action", "snooker", "staradvs", "bridgesquad", AUDIENCE})


class RadarConfigBlocked(ValueError):
    pass


def candidate_config(active, vault_service):
    try:
        return derive_candidate(active, vault_service, audience=AUDIENCE, registered=KNOWN)
    except ConsumerConfigBlocked as exc:
        raise RadarConfigBlocked(str(exc)) from None
