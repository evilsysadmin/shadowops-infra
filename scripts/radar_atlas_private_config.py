"""Fixed private config adapter; never rotates or overwrites Atlas custody.

The future root operator must hold the shared Atlas lock. No CLI, Vault access
or service activation. The reviewed prepare helper supplies creation-only I/O.
"""
from pathlib import Path
import stat

from radar_atlas_activation import ActivationBlocked
from radar_atlas_release_pair import RADAR_CONFIG
from identity_staging_atlas_transition import ALLOWED_CONFIGS, TACTICAL_CONFIG
from identity_staging_atlas_bridgesquad_release import BRIDGESQUAD_CONFIG

from identity_staging_atlas_pawn_action_release import PAWN_CONFIG

LIMIT = 131072


class PrivateConfig:
    def __init__(self, prepare, *, candidate_source=RADAR_CONFIG, registered_policy=None):
        if registered_policy is not None:
            from project_registered_identity_transition import ReleasePolicy
            if not isinstance(registered_policy, ReleasePolicy) or candidate_source != registered_policy.candidate_config:
                raise ActivationBlocked("Unreviewed candidate path")
        elif candidate_source not in (RADAR_CONFIG, TACTICAL_CONFIG, BRIDGESQUAD_CONFIG, PAWN_CONFIG):
            raise ActivationBlocked("Unreviewed candidate path")
        self.prepare = prepare
        self.candidate_source = candidate_source
        self.registered_policy = registered_policy

    def _path(self, source):
        allowed = ALLOWED_CONFIGS | {RADAR_CONFIG}
        if self.candidate_source in (BRIDGESQUAD_CONFIG, PAWN_CONFIG):
            allowed = allowed | {BRIDGESQUAD_CONFIG}
        if self.candidate_source == PAWN_CONFIG:
            allowed = allowed | {PAWN_CONFIG}
        if self.registered_policy is not None:
            allowed = allowed | {BRIDGESQUAD_CONFIG, PAWN_CONFIG}
            try:
                registered = self.registered_policy.registered_path(source)
            except ValueError:
                raise ActivationBlocked("Untrusted private config path") from None
        else:
            registered = None
        if not isinstance(source, str):
            raise ActivationBlocked("Untrusted private config path")
        path = registered if registered is not None else next(
            (Path(item) for item in allowed if item == source), None)
        if path is None:
            raise ActivationBlocked("Untrusted private config path")
        self.prepare.trusted_dir(path.parent)
        return path

    def _metadata(self, path):
        meta = path.lstat()
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 65532
                or meta.st_gid != 65532 or stat.S_IMODE(meta.st_mode) != 0o400
                or meta.st_nlink != 1 or not 0 < meta.st_size <= LIMIT):
            raise ActivationBlocked("Untrusted private config metadata")
        return (meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns)

    def load(self, source):
        path = self._path(source)
        before = self._metadata(path)
        result = self.prepare.load_private(path, 65532)
        if self._metadata(path) != before or not isinstance(result, dict):
            raise ActivationBlocked("Private config changed during read")
        if result.get("environment") != "staging":
            raise ActivationBlocked("Staging custody required")
        return result

    def stage(self, source, config):
        if source != self.candidate_source or not isinstance(config, dict) or config.get("environment") != "staging":
            raise ActivationBlocked("Only selected staging candidate may be created")
        path = self._path(source)
        try:
            path.lstat()
        except FileNotFoundError:
            self.prepare._write_new(path, config, 65532)
        # Existing candidates are only reusable if their exact content matches.
        # Do not recreate a mismatched or unsafe file, even after an error.
        if self.load(source) != config:
            raise ActivationBlocked("Candidate custody differs")
