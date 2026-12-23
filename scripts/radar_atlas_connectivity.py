"""Radar-specific connectivity adapter for a future locked host operator.

Only fixed release paths, private files and independently admitted images.
The legacy standalone CLI remains unchanged.
"""
from pathlib import Path
import stat

from radar_atlas_release_pair import _check_release, RADAR_CONFIG
from radar_atlas_activation import ActivationBlocked
from identity_staging_atlas_bridgesquad_release import BRIDGESQUAD_CONFIG, check_release as check_bridge


from identity_staging_atlas_pawn_action_release import PAWN_CONFIG, check_release as check_pawn


def connectivity(release, *, preflight, image_admitted, runner, nonce=None, include_bridgesquad=False,
                 include_pawn_action=False, registered_policy=None):
    if registered_policy is not None:
        from project_registered_identity_transition import ReleasePolicy
        if not isinstance(registered_policy, ReleasePolicy) or include_bridgesquad or include_pawn_action:
            raise ActivationBlocked("Untrusted registered release policy")
        registered_policy.check_release(release)
    else:
        (check_pawn if include_pawn_action else check_bridge if include_bridgesquad else _check_release)(release)
    if image_admitted(dict(release)) is not True:
        raise ActivationBlocked("Image provenance not admitted")
    path = (registered_policy.config_path(release) if registered_policy is not None
            else Path(release["config"]))
    for parent in path.parents:
        meta = parent.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
            raise ActivationBlocked("Untrusted connectivity directory")
    meta = path.lstat()
    if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 65532
            or stat.S_IMODE(meta.st_mode) != 0o400
            or meta.st_nlink != 1 or not 0 < meta.st_size <= 131072):
        raise ActivationBlocked("Untrusted connectivity config")
    if registered_policy is not None or path == Path(RADAR_CONFIG) or ((include_bridgesquad or include_pawn_action) and path == Path(BRIDGESQUAD_CONFIG)) or (include_pawn_action and path == Path(PAWN_CONFIG)):
        result = preflight._execute_fixed(release["digest"], release["source_sha"],
                                          runner, nonce, path)
    else:
        result = preflight.execute(release["digest"], release["source_sha"],
                                   runner=runner, nonce=nonce, config_path=path)
    return result == ("IDENTITY_ATLAS_PREFLIGHT_OK source_sha=" + release["source_sha"]
                      + " digest=" + release["digest"])
