"""Registered consumer transition contract, without host or Vault authority.

Only a future protected host adapter holding the shared Atlas lock may call
this orchestration. Existing fixed operators remain unchanged. The candidate
path is derived from the validated catalog, never passed in by an operator.
"""
from copy import deepcopy
from pathlib import Path
import re

import project_onboarding as onboarding
from project_registered_identity import ConsumerPolicy, RegisteredIdentityBlocked, PORTAL_AUDIENCE
from identity_staging_atlas_activation import activate_consumer, ActivationBlocked
from identity_staging_atlas_transition import (
    AtlasTransitionBlocked, TransitionCheckpoint, DIGEST, TARGET,
    _image_from_fixed_config,
)
from identity_staging_atlas_release_pair import SHA, SOURCE, _guarded_pair
from identity_staging_atlas_policy import _validate_fixed_config
import identity_staging_atlas_pawn_action_release as predecessor


CONFIG_ROOT = Path("/etc/shadowops/identity-staging")
INVITE_CONFIG = str(CONFIG_ROOT / "atlas-registration-invite-service.json")
LIFECYCLE_WRITER_CONFIG = str(CONFIG_ROOT / "atlas-lifecycle-v3-writer-service.json")
LIFECYCLE_ENABLED_CONFIG = str(CONFIG_ROOT / "atlas-lifecycle-v3-enabled-service.json")


class ReleasePolicy:
    def __init__(self, project, *, root=onboarding.ROOT):
        self.root = root
        self.consumer = ConsumerPolicy(project, root=root)
        # Derive a fixed snapshot of admissible paths from reviewed registration,
        # never reconstruct a filesystem path from a Docker or journal string.
        self._registered_paths = {path:Path(path) for path in (INVITE_CONFIG,LIFECYCLE_WRITER_CONFIG,LIFECYCLE_ENABLED_CONFIG)}
        # The staging root portal has its explicit Identity registration, but
        # deliberately no generic game descriptor or publisher. ConsumerPolicy
        # must still admit the exact pending registration before a path exists.
        candidates = set(onboarding.catalog(root)) | {PORTAL_AUDIENCE}
        for name in sorted(candidates):
            try:
                consumer = ConsumerPolicy(name, root=root)
            except RegisteredIdentityBlocked:
                continue
            path = CONFIG_ROOT / ("atlas-registered-" + consumer.audience + "-service.json")
            self._registered_paths[str(path)] = path
        self.candidate_config = str(CONFIG_ROOT / (
            "atlas-registered-" + self.consumer.audience + "-service.json"))
        if self.candidate_config not in self._registered_paths:
            raise AtlasTransitionBlocked("Selected registered config absent from reviewed catalog")

    def registered_path(self, source):
        """Return the reviewed Path object, not the untrusted observation."""
        if not isinstance(source, str):
            return None
        path = self._registered_paths.get(source)
        if path is None and re.fullmatch(
                re.escape(str(CONFIG_ROOT)) + r"/atlas-registered-[a-z][a-z0-9]*(?:-[a-z0-9]+)*-service\.json", source):
            raise AtlasTransitionBlocked("Unregistered Atlas config")
        return path

    def registered_config(self, source):
        return self.registered_path(source) is not None

    def config_path(self, release):
        self.check_release(release)
        source = release["config"]
        path = self.registered_path(source)
        if path is not None:
            return path
        # The predecessor contract is an explicit finite set of legacy paths.
        for legacy in predecessor.PREDECESSORS | {predecessor.PAWN_CONFIG}:
            if source == legacy:
                return Path(legacy)
        raise AtlasTransitionBlocked("Untrusted Atlas config")

    def check_release(self, release):
        if not isinstance(release, dict):
            raise AtlasTransitionBlocked("Invalid registered release identity")
        if release.get("config") != self.candidate_config and not self.registered_config(release.get("config")):
            predecessor.check_release(release)
            return
        if (set(release) != {"digest", "source_sha", "config"}
                or not isinstance(release["digest"], str)
                or not DIGEST.fullmatch(release["digest"])
                or not isinstance(release["source_sha"], str)
                or not SHA.fullmatch(release["source_sha"])):
            raise AtlasTransitionBlocked("Invalid registered release identity")

    def check_pair(self, previous, candidate):
        self.check_release(previous)
        self.check_release(candidate)
        # Admit reviewed legacy releases and exact registered predecessor paths.
        # A same-path replay is not a transition to a new consumer.
        if previous["config"] == self.candidate_config:
            raise AtlasTransitionBlocked("Registered candidate already active")
        if candidate["config"] != self.candidate_config:
            raise AtlasTransitionBlocked("Invalid registered candidate config")
        if (previous["digest"] != candidate["digest"]
                or previous["source_sha"] != candidate["source_sha"]):
            raise AtlasTransitionBlocked("Registered onboarding must retain the active Identity image")

    def validate_compose(self, config, release):
        self.check_release(release)
        path = self.registered_path(release["config"])
        if path is not None:
            return _validate_fixed_config(config, release["digest"], str(path))
        return predecessor.validate_compose(config, release)

    def observe_release(self, rows):
        if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
            raise AtlasTransitionBlocked("Ambiguous Atlas release")
        mounts = rows[0].get("Mounts")
        if not isinstance(mounts, list) or len(mounts) > 16:
            raise AtlasTransitionBlocked("Ambiguous Atlas mounts")
        sources = [m.get("Source") for m in mounts if isinstance(m, dict)
                   and m.get("Destination") == TARGET]
        path = self.registered_path(sources[0]) if len(sources) == 1 else None
        if path is None:
            return predecessor.observe_release(rows)
        digest = _image_from_fixed_config(rows, str(path))
        labels = rows[0]["Config"]["Labels"]
        if labels.get("org.opencontainers.image.source") != SOURCE:
            raise AtlasTransitionBlocked("Untrusted Atlas source identity")
        result = {"digest": digest, "source_sha": labels.get("org.opencontainers.image.revision"),
                  "config": str(path)}
        self.check_release(result)
        return result

    def checkpoint(self, directory, *, expected_uid=0):
        return RegisteredCheckpoint(directory, policy=self, expected_uid=expected_uid)

    def guarded_release(self, previous, candidate, *, journal, activate, verify):
        self.check_pair(previous, candidate)
        if not isinstance(journal, RegisteredCheckpoint) or journal.policy is not self:
            raise AtlasTransitionBlocked("Checkpoint must match selected registered policy")
        return _guarded_pair(previous, candidate, journal=journal, activate=activate, verify=verify)

    def activate(self, previous, candidate, *, journal, **callbacks):
        """Delegate to existing checked transition; no caller overrides policy hooks."""
        self.check_pair(previous, candidate)
        if not isinstance(journal, RegisteredCheckpoint) or journal.policy is not self:
            raise AtlasTransitionBlocked("Checkpoint must match selected registered policy")
        return activate_consumer(
            previous, candidate, journal=journal, check_pair=self.check_pair,
            candidate_config=self.consumer.candidate_config,
            callbacks_for=self.consumer.callbacks_for,
            validate_compose=self.validate_compose,
            guarded_release=self.guarded_release, **callbacks)


    def check_image_pair(self, previous, candidate):
        """Only a distinct image on the exact active registered mount."""
        self.check_release(previous)
        self.check_release(candidate)
        if (not self.registered_config(previous["config"])
                or previous["config"] != candidate["config"]
                or previous["digest"] == candidate["digest"]
                or previous["source_sha"] == candidate["source_sha"]):
            raise AtlasTransitionBlocked("Distinct image and unchanged registered config required")

    def unchanged_image_config(self, active, supplied):
        """Retain every active proof, origin and reviewed database connection."""
        from identity_staging_atlas_consumer_config import _consumers, DATABASE_FIELDS, LIFECYCLE_FIELDS, validate_active_atlas, ConsumerConfigBlocked
        self.consumer.callbacks_for(active)
        if (not isinstance(supplied, dict) or supplied.get("environment") != "staging"
                or "registered_origins" in supplied):
            raise ActivationBlocked("Registered Atlas custody required")
        self.consumer._runtime_origins(supplied.get("consumers"))
        known = frozenset(self.consumer._callbacks)
        old, new = _consumers(active, known), _consumers(supplied, known)
        if not set(old) <= set(new) or any(new[k] != value for k, value in old.items()):
            raise ActivationBlocked("Active consumer custody differs")
        excluded = DATABASE_FIELDS | LIFECYCLE_FIELDS | {"consumers", "registered_origins"}
        if ({k: v for k, v in active.items() if k not in excluded}
                != {k: v for k, v in supplied.items() if k not in excluded}):
            raise ActivationBlocked("Non-database custody changed")
        try:validate_active_atlas(active,supplied)
        except ConsumerConfigBlocked:raise ActivationBlocked("Registered Atlas custody required") from None
        return deepcopy(active)

    def image_checkpoint(self, directory, *, expected_uid=0):
        return RegisteredImageCheckpoint(directory, policy=self, expected_uid=expected_uid)

    def activate_image(self, previous, candidate, *, journal, **callbacks):
        """Existing rollback engine, no config writes or new consumer."""
        self.check_image_pair(previous, candidate)
        if not isinstance(journal, RegisteredImageCheckpoint) or journal.policy is not self:
            raise AtlasTransitionBlocked("Registered image checkpoint required")

        def guard(old, new, *, journal, activate, verify):
            self.check_image_pair(old, new)
            if not isinstance(journal, RegisteredImageCheckpoint) or journal.policy is not self:
                raise AtlasTransitionBlocked("Registered image checkpoint required")
            return _guarded_pair(old, new, journal=journal, activate=activate, verify=verify)

        def retain(path, config):
            if path != previous["config"] or callbacks["load_config"](path) != config:
                raise ActivationBlocked("Active config changed")

        callbacks["stage_config"] = retain
        return activate_consumer(
            previous, candidate, journal=journal, check_pair=self.check_image_pair,
            candidate_config=self.unchanged_image_config,
            callbacks_for=self.consumer.callbacks_for,
            validate_compose=self.validate_compose,
            guarded_release=guard, **callbacks)


class RegisteredCheckpoint(TransitionCheckpoint):
    MAX_CHECKPOINT_BYTES = 1024

    def __init__(self, directory, *, policy, expected_uid=0):
        super().__init__(directory, expected_uid=expected_uid)
        self.policy = policy

    def _check_digests(self, previous, candidate):
        self.policy.check_pair(previous, candidate)


class RegisteredImageCheckpoint(RegisteredCheckpoint):
    def _check_digests(self, previous, candidate):
        self.policy.check_image_pair(previous, candidate)
