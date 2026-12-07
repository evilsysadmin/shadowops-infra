"""Bridge Squad's fixed staging release boundary; no host or deployment authority."""
from identity_staging_atlas_transition import (
    ALLOWED_CONFIGS, DIGEST, TARGET, AtlasTransitionBlocked, TransitionCheckpoint,
    _image_from_fixed_config,
)
from identity_staging_atlas_release_pair import SHA, SOURCE, _guarded_pair
from identity_staging_atlas_policy import _validate_fixed_config
from radar_atlas_release_pair import (
    RADAR_CONFIG, observe_release as observe_existing,
    validate_compose as validate_existing, _check_release as check_existing,
)
from identity_staging_atlas_consumer_config import candidate_config as derive
from radar_atlas_activation import ORIGINS

AUDIENCE = "bridgesquad"
BRIDGESQUAD_CONFIG = "/etc/shadowops/identity-staging/atlas-bridgesquad-service.json"
PREDECESSORS = ALLOWED_CONFIGS | {RADAR_CONFIG}
STAGING_ORIGINS = {**ORIGINS, "tactical": "tactical"}


def candidate_config(active, vault):
    return derive(active, vault, audience=AUDIENCE,
                  registered=frozenset(STAGING_ORIGINS), allow_dormant=True)


def check_release(release):
    if isinstance(release, dict) and release.get("config") == BRIDGESQUAD_CONFIG:
        if (set(release) != {"digest", "source_sha", "config"}
                or not isinstance(release["digest"], str)
                or not DIGEST.fullmatch(release["digest"])
                or not isinstance(release["source_sha"], str)
                or not SHA.fullmatch(release["source_sha"])):
            raise AtlasTransitionBlocked("Invalid Bridge Squad release identity")
        return
    check_existing(release)


def check_pair(previous, candidate):
    check_release(previous)
    check_release(candidate)
    if (previous["config"] not in PREDECESSORS
            or candidate["config"] != BRIDGESQUAD_CONFIG):
        raise AtlasTransitionBlocked("Invalid Bridge Squad config transition")
    if previous["digest"] == candidate["digest"] and previous["source_sha"] != candidate["source_sha"]:
        raise AtlasTransitionBlocked("Conflicting image source identity")


def observe_release(rows):
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise AtlasTransitionBlocked("Ambiguous Atlas release")
    mounts = rows[0].get("Mounts")
    if not isinstance(mounts, list):
        raise AtlasTransitionBlocked("Ambiguous Atlas mounts")
    sources = [m.get("Source") for m in mounts if isinstance(m, dict)
               and m.get("Destination") == TARGET]
    if sources != [BRIDGESQUAD_CONFIG]:
        return observe_existing(rows)
    digest = _image_from_fixed_config(rows, BRIDGESQUAD_CONFIG)
    labels = rows[0]["Config"]["Labels"]
    sha = labels.get("org.opencontainers.image.revision")
    if (labels.get("org.opencontainers.image.source") != SOURCE
            or not isinstance(sha, str) or not SHA.fullmatch(sha)):
        raise AtlasTransitionBlocked("Untrusted Atlas source identity")
    return {"digest": digest, "source_sha": sha, "config": BRIDGESQUAD_CONFIG}


def validate_compose(config, release):
    check_release(release)
    if release["config"] == BRIDGESQUAD_CONFIG:
        return _validate_fixed_config(config, release["digest"], BRIDGESQUAD_CONFIG)
    return validate_existing(config, release)


class BridgeSquadCheckpoint(TransitionCheckpoint):
    MAX_CHECKPOINT_BYTES = 1024
    _check_digests = staticmethod(check_pair)


def guarded_release(previous, candidate, *, journal, activate, verify):
    check_pair(previous, candidate)
    _guarded_pair(previous, candidate, journal=journal, activate=activate, verify=verify)
