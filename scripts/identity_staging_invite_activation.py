"""Initial staging invitation config-only transition; no authority by itself."""
from copy import deepcopy
import re

from identity_staging_atlas_activation import activate_consumer, ActivationBlocked
from identity_staging_atlas_release_pair import _guarded_pair
from project_registered_identity_transition import ReleasePolicy, RegisteredCheckpoint, INVITE_CONFIG
from project_registered_identity import PORTAL_AUDIENCE

FIELD = "registration_invite_sha256"
DIGEST = re.compile(r"[a-f0-9]{64}\Z")


class InviteReleasePolicy(ReleasePolicy):
    """Reuse the reviewed registered image, callbacks, config and rollback fences."""
    def __init__(self, *, root):
        super().__init__(PORTAL_AUDIENCE, root=root)
        self.candidate_config = INVITE_CONFIG

    def check_pair(self, previous, candidate):
        self.check_release(previous)
        self.check_release(candidate)
        if (not self.registered_config(previous["config"]) or previous["config"] == INVITE_CONFIG
                or candidate["config"] != INVITE_CONFIG
                or previous["digest"] != candidate["digest"]
                or previous["source_sha"] != candidate["source_sha"]):
            raise ActivationBlocked("Invalid staging invitation configuration transition")

    def invitation_config(self, active, supplied):
        if not isinstance(supplied, dict) or not isinstance(supplied.get(FIELD), str) or not DIGEST.fullmatch(supplied[FIELD]):
            raise ActivationBlocked("Staging invitation custody missing")
        if FIELD in active:
            raise ActivationBlocked("Initial invitation activation only")
        # Remove only the new policy from the independently read Vault copy,
        # then compare every active consumer proof and all other custody.
        unchanged = deepcopy(supplied)
        digest = unchanged.pop(FIELD)
        result = self.unchanged_image_config(active, unchanged)
        result[FIELD] = digest
        return result

    def activate(self, previous, candidate, *, journal, **callbacks):
        self.check_pair(previous, candidate)
        if not isinstance(journal, RegisteredCheckpoint) or journal.policy is not self:
            raise ActivationBlocked("Invitation checkpoint required")
        return activate_consumer(previous, candidate, journal=journal,
            check_pair=self.check_pair, candidate_config=self.invitation_config,
            callbacks_for=self.consumer.callbacks_for,
            validate_compose=self.validate_compose,
            guarded_release=self.guarded_release, **callbacks)


def initial_invitation_transition(old, source_sha, digest, *, policy):
    policy.check_release(old)
    if old["source_sha"] != source_sha or old["digest"] != digest:
        raise ActivationBlocked("Expected previous release differs")
    candidate = {**old, "config": INVITE_CONFIG}
    policy.check_pair(old, candidate)
    return candidate
