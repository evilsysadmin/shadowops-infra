"""Offline Atlas image+configuration identity and rollback checkpoint.

No deployment or provider access. A privileged caller must independently admit
the image, verify custody of both immutable private configs, backup/restore and
public audiences before clearing a transition.
"""
from copy import deepcopy
import re

from identity_staging_atlas_transition import (
    ALLOWED_CONFIGS, CONFIG, SNOOKER_CONFIG, STARADVS_CONFIG, TACTICAL_CONFIG, TARGET, DIGEST,
    AtlasTransitionBlocked, TransitionCheckpoint, image_from_atlas_container,
)

SHA = re.compile(r"[a-f0-9]{40}\Z")
SOURCE = "https://github.com/evilsysadmin/shadowops-infra"


def live_release(rows):
    """Identify the actual allowed read-only mount, digest and source SHA."""
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise AtlasTransitionBlocked("Ambiguous Atlas release")
    mounts = rows[0].get("Mounts")
    if not isinstance(mounts, list) or len(mounts) > 16:
        raise AtlasTransitionBlocked("Ambiguous Atlas mounts")
    sources = [m.get("Source") for m in mounts if isinstance(m, dict)
               and m.get("Destination") == TARGET]
    if (len(sources) != 1 or not isinstance(sources[0], str)
            or sources[0] not in ALLOWED_CONFIGS):
        raise AtlasTransitionBlocked("Untrusted Atlas config source")
    digest = image_from_atlas_container(rows, config_source=sources[0])
    labels = rows[0]["Config"]["Labels"]
    sha = labels.get("org.opencontainers.image.revision")
    if (labels.get("org.opencontainers.image.source") != SOURCE
            or not isinstance(sha, str) or not SHA.fullmatch(sha)):
        raise AtlasTransitionBlocked("Untrusted Atlas source identity")
    return {"digest": digest, "source_sha": sha, "config": sources[0]}


def _check_release_identities(previous, candidate):
    for release in (previous, candidate):
        if (not isinstance(release, dict)
                or set(release) != {"digest", "source_sha", "config"}
                or not isinstance(release["digest"], str)
                or not DIGEST.fullmatch(release["digest"])
                or not isinstance(release["source_sha"], str)
                or not SHA.fullmatch(release["source_sha"])
                or not isinstance(release["config"], str)
                or release["config"] not in ALLOWED_CONFIGS):
            raise AtlasTransitionBlocked("Invalid Atlas release identity")
    if (previous["digest"] == candidate["digest"]
            and previous["source_sha"] != candidate["source_sha"]):
        raise AtlasTransitionBlocked("Conflicting image source identity")


def check_pair(previous, candidate):
    """Preserve the existing Star Adventures release contract."""
    _check_release_identities(previous, candidate)
    if (previous["config"] not in {CONFIG, SNOOKER_CONFIG}
            or candidate["config"] != STARADVS_CONFIG):
        raise AtlasTransitionBlocked("Invalid Star Adventures config transition")


def check_tactical_pair(previous, candidate):
    """Only a distinct, fixed Tactical configuration may follow a known release."""
    _check_release_identities(previous, candidate)
    if (previous["config"] not in {CONFIG, SNOOKER_CONFIG, STARADVS_CONFIG}
            or candidate["config"] != TACTICAL_CONFIG):
        raise AtlasTransitionBlocked("Invalid Tactical config transition")


class ReleaseCheckpoint(TransitionCheckpoint):
    """Same exclusive pending path as legacy deploy; persist only fixed identities.

    The legacy reader cannot clear a pair-shaped record. A pending legacy
    record likewise cannot be cleared by this class.
    """
    MAX_CHECKPOINT_BYTES = 1024
    _check_digests = staticmethod(check_pair)


def guarded_release(previous, candidate, *, journal, activate, verify):
    """Verify exact image AND config; a config-only change may reuse the image."""
    check_pair(previous, candidate)
    _guarded_pair(previous, candidate, journal=journal, activate=activate, verify=verify)


class TacticalReleaseCheckpoint(ReleaseCheckpoint):
    """Same exclusive pending journal, with the Tactical-only pair contract."""
    _check_digests = staticmethod(check_tactical_pair)


def guarded_tactical_release(previous, candidate, *, journal, activate, verify):
    check_tactical_pair(previous, candidate)
    _guarded_pair(previous, candidate, journal=journal, activate=activate, verify=verify)


def _guarded_pair(previous, candidate, *, journal, activate, verify):
    previous, candidate = deepcopy(previous), deepcopy(candidate)
    journal.begin(previous, candidate)
    try:
        activate(deepcopy(candidate))
        if verify(deepcopy(candidate)) is not True:
            raise AtlasTransitionBlocked("Candidate release not proven")
    except Exception:
        try:
            activate(deepcopy(previous))
            if verify(deepcopy(previous)) is not True:
                raise AtlasTransitionBlocked("Previous release not proven")
        except Exception:
            raise AtlasTransitionBlocked(
                "Atlas rollback unverified; checkpoint retained") from None
        journal.clear(previous, candidate)
        raise AtlasTransitionBlocked("Candidate failed; previous release verified") from None
    journal.clear(previous, candidate)
