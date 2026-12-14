"""Pawn Action's fixed Atlas config-only transition; no host authority."""
from identity_staging_atlas_transition import (
    DIGEST, TARGET, AtlasTransitionBlocked, TransitionCheckpoint, _image_from_fixed_config,
)
from identity_staging_atlas_release_pair import SHA, SOURCE, _guarded_pair
from identity_staging_atlas_policy import _validate_fixed_config
from identity_staging_atlas_consumer_config import candidate_config as derive
import identity_staging_atlas_bridgesquad_release as bridge

AUDIENCE = "pawn-action"
PAWN_CONFIG = "/etc/shadowops/identity-staging/atlas-pawn-action-service.json"
PREDECESSORS = bridge.PREDECESSORS | {bridge.BRIDGESQUAD_CONFIG}
STAGING_ORIGINS = dict(bridge.STAGING_ORIGINS)


def candidate_config(active, vault):
    return derive(active, vault, audience=AUDIENCE,
                  registered=frozenset(STAGING_ORIGINS), allow_dormant=True)


def check_release(release):
    if isinstance(release, dict) and release.get("config") == PAWN_CONFIG:
        if (set(release) != {"digest", "source_sha", "config"}
                or not isinstance(release["digest"], str)
                or not DIGEST.fullmatch(release["digest"])
                or not isinstance(release["source_sha"], str)
                or not SHA.fullmatch(release["source_sha"])):
            raise AtlasTransitionBlocked("Invalid Pawn Action release identity")
        return
    bridge.check_release(release)


def check_pair(previous, candidate):
    check_release(previous)
    check_release(candidate)
    if (previous["config"] not in PREDECESSORS
            or candidate["config"] != PAWN_CONFIG
            or previous["digest"] != candidate["digest"]
            or previous["source_sha"] != candidate["source_sha"]):
        raise AtlasTransitionBlocked("Pawn Action requires a config-only Atlas transition")


def observe_release(rows):
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise AtlasTransitionBlocked("Ambiguous Atlas release")
    mounts = rows[0].get("Mounts")
    if not isinstance(mounts, list):
        raise AtlasTransitionBlocked("Ambiguous Atlas mounts")
    sources = [m.get("Source") for m in mounts if isinstance(m, dict)
               and m.get("Destination") == TARGET]
    if sources != [PAWN_CONFIG]:
        return bridge.observe_release(rows)
    digest = _image_from_fixed_config(rows, PAWN_CONFIG)
    labels = rows[0]["Config"]["Labels"]
    sha = labels.get("org.opencontainers.image.revision")
    if (labels.get("org.opencontainers.image.source") != SOURCE
            or not isinstance(sha, str) or not SHA.fullmatch(sha)):
        raise AtlasTransitionBlocked("Untrusted Atlas source identity")
    return {"digest": digest, "source_sha": sha, "config": PAWN_CONFIG}


def validate_compose(config, release):
    check_release(release)
    if release["config"] == PAWN_CONFIG:
        return _validate_fixed_config(config, release["digest"], PAWN_CONFIG)
    return bridge.validate_compose(config, release)


class PawnActionCheckpoint(TransitionCheckpoint):
    MAX_CHECKPOINT_BYTES = 1024
    _check_digests = staticmethod(check_pair)


def guarded_release(previous, candidate, *, journal, activate, verify):
    check_pair(previous, candidate)
    _guarded_pair(previous, candidate, journal=journal, activate=activate, verify=verify)
