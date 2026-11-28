"""Radar-only Atlas release contract. No host access or deployment authority."""
from identity_staging_atlas_transition import (
    ALLOWED_CONFIGS, DIGEST, TARGET, AtlasTransitionBlocked, TransitionCheckpoint,
    _image_from_fixed_config,
)
from identity_staging_atlas_release_pair import SHA, SOURCE, live_release, _guarded_pair
from identity_staging_atlas_policy import validate_atlas_compose, _validate_fixed_config

RADAR_CONFIG = "/etc/shadowops/identity-staging/atlas-cyberradar-service.json"


def observe_release(rows):
    # Existing observers intentionally remain unable to adopt Radar.
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise AtlasTransitionBlocked("Ambiguous Atlas release")
    mounts = rows[0].get("Mounts")
    if not isinstance(mounts, list):
        raise AtlasTransitionBlocked("Ambiguous Atlas mounts")
    sources = [m.get("Source") for m in mounts if isinstance(m, dict)
               and m.get("Destination") == TARGET]
    if sources != [RADAR_CONFIG]:
        return live_release(rows)
    digest = _image_from_fixed_config(rows, RADAR_CONFIG)
    labels = rows[0]["Config"]["Labels"]
    sha = labels.get("org.opencontainers.image.revision")
    if labels.get("org.opencontainers.image.source") != SOURCE or not isinstance(sha, str) or not SHA.fullmatch(sha):
        raise AtlasTransitionBlocked("Untrusted Atlas source identity")
    return {"digest": digest, "source_sha": sha, "config": RADAR_CONFIG}


def validate_compose(config, release):
    _check_release(release)
    if release["config"] == RADAR_CONFIG:
        return _validate_fixed_config(config, release["digest"], RADAR_CONFIG)
    return validate_atlas_compose(config, release["digest"], config_source=release["config"])


def _check_release(release):
    if (not isinstance(release, dict) or set(release) != {"digest", "source_sha", "config"}
            or not isinstance(release["digest"], str) or not DIGEST.fullmatch(release["digest"])
            or not isinstance(release["source_sha"], str) or not SHA.fullmatch(release["source_sha"])
            or not isinstance(release["config"], str)
            or release["config"] not in ALLOWED_CONFIGS | {RADAR_CONFIG}):
        raise AtlasTransitionBlocked("Invalid Radar release identity")


def check_pair(previous, candidate):
    _check_release(previous)
    _check_release(candidate)
    if previous["config"] not in ALLOWED_CONFIGS or candidate["config"] != RADAR_CONFIG:
        raise AtlasTransitionBlocked("Invalid Radar config transition")
    if previous["digest"] == candidate["digest"] and previous["source_sha"] != candidate["source_sha"]:
        raise AtlasTransitionBlocked("Conflicting image source identity")


class RadarCheckpoint(TransitionCheckpoint):
    MAX_CHECKPOINT_BYTES = 1024
    _check_digests = staticmethod(check_pair)


def guarded_release(previous, candidate, *, journal, activate, verify):
    """Offline callback contract; real callers must hold the shared Atlas lock."""
    check_pair(previous, candidate)
    _guarded_pair(previous, candidate, journal=journal, activate=activate, verify=verify)
