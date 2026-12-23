"""Offline canonical Atlas release contract; no privileged host entrypoint.

Reuse the existing release-pair journal, rollback and Compose policy.
Canonicalization is a config-path-only transition: the image, source SHA,
and complete private JSON values must remain identical.
"""
from pathlib import Path

import a1_atlas_binding_inventory as inventory
import a1_atlas_doctor as doctor
from a1_atlas_plan import encoded
from identity_staging_atlas_transition import (
    AtlasTransitionBlocked, DIGEST, TARGET, TransitionCheckpoint,
    _image_from_fixed_config,
)
from identity_staging_atlas_release_pair import SHA, SOURCE, _guarded_pair
from identity_staging_atlas_policy import _validate_fixed_config
import identity_staging_atlas_pawn_action_release as pawn

CANONICAL = inventory.CANONICAL
PREDECESSORS = pawn.PREDECESSORS | {pawn.PAWN_CONFIG}


def check_release(release):
    if (not isinstance(release, dict)
            or set(release) != {"digest", "source_sha", "config"}
            or not isinstance(release["digest"], str)
            or not DIGEST.fullmatch(release["digest"])
            or not isinstance(release["source_sha"], str)
            or not SHA.fullmatch(release["source_sha"])
            or not isinstance(release["config"], str)
            or release["config"] not in PREDECESSORS | {CANONICAL}):
        raise AtlasTransitionBlocked("Invalid canonical Atlas release identity")
    if release["config"] != CANONICAL:
        pawn.check_release(release)


def check_pair(previous, candidate):
    check_release(previous)
    check_release(candidate)
    if (previous["config"] not in PREDECESSORS
            or candidate["config"] != CANONICAL
            or previous["digest"] != candidate["digest"]
            or previous["source_sha"] != candidate["source_sha"]):
        raise AtlasTransitionBlocked("Canonical Atlas transition must change only the config path")


def observe_release(rows):
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise AtlasTransitionBlocked("Ambiguous Atlas release")
    mounts = rows[0].get("Mounts")
    if not isinstance(mounts, list) or len(mounts) > 16:
        raise AtlasTransitionBlocked("Ambiguous Atlas mounts")
    sources = [m.get("Source") for m in mounts if isinstance(m, dict)
               and m.get("Destination") == TARGET]
    if sources != [CANONICAL]:
        return pawn.observe_release(rows)
    digest = _image_from_fixed_config(rows, CANONICAL)
    labels = rows[0]["Config"]["Labels"]
    release = {"digest": digest, "source_sha": labels.get("org.opencontainers.image.revision"),
               "config": CANONICAL}
    if labels.get("org.opencontainers.image.source") != SOURCE:
        raise AtlasTransitionBlocked("Untrusted Atlas source identity")
    check_release(release)
    return release


def validate_compose(config, release):
    check_release(release)
    if release["config"] == CANONICAL:
        return _validate_fixed_config(config, release["digest"], CANONICAL)
    return pawn.validate_compose(config, release)


def verify_equivalent_configs(previous, candidate, *, load, registered):
    """Compare complete private host configs; return no values or hashes."""
    check_pair(previous, candidate)
    try:
        active = load(Path(previous["config"]))
        target = load(Path(candidate["config"]))
        doctor.audit_config(active, registered)
        doctor.audit_config(target, registered)
        if encoded(active) != encoded(target):
            raise AtlasTransitionBlocked("Canonical config changes private values")
        if (encoded(load(Path(previous["config"]))) != encoded(active)
                or encoded(load(Path(candidate["config"]))) != encoded(target)):
            raise AtlasTransitionBlocked("Canonical config changed during comparison")
    except AtlasTransitionBlocked:
        raise
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        raise AtlasTransitionBlocked("Canonical private config comparison blocked") from None
    return True


class CanonicalCheckpoint(TransitionCheckpoint):
    # Same exclusive journal as the existing release operators.
    MAX_CHECKPOINT_BYTES = 1024
    _check_digests = staticmethod(check_pair)


def guarded_release(previous, candidate, *, journal, activate, verify,
                    load, registered, admission):
    """Callback-only; a future protected operator must hold the shared lock.

    Admission must independently prove image, live mounted bytes, backup,
    connectivity/RBAC and existing consumer journeys. This module cannot
    establish any of these or acquire host authority.
    """
    check_pair(previous, candidate)
    verify_equivalent_configs(previous, candidate, load=load, registered=registered)
    if admission(dict(previous), dict(candidate)) is not True:
        raise AtlasTransitionBlocked("Canonical release admission not proven")
    # Recheck after potentially slow external admission before creating journal.
    verify_equivalent_configs(previous, candidate, load=load, registered=registered)
    _guarded_pair(previous, candidate, journal=journal, activate=activate, verify=verify)
