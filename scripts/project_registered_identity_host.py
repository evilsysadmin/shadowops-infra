"""Compose the reviewed registered policy with the shared locked host sequence.

No CLI, install, root entrypoint, or expansion of existing dispatch allowlists.
A future authorized caller must supply trusted host helpers and Vault custody.
"""
from functools import partial

import project_onboarding as onboarding
from project_registered_identity_transition import ReleasePolicy
import radar_atlas_host_operator as host
from radar_atlas_private_config import PrivateConfig
from radar_atlas_host_observation import HostObservation, exact_callback
from identity_staging_atlas_bridgesquad_release import PREDECESSORS, BRIDGESQUAD_CONFIG


class RegisteredPrivateConfig(PrivateConfig):
    def __init__(self, prepare, policy):
        if not isinstance(policy, ReleasePolicy):
            raise host.ActivationBlocked("Invalid registered custody policy")
        self.prepare = prepare
        self.candidate_source = policy.candidate_config
        self.policy = policy

    def _allowed_sources(self):
        return PREDECESSORS | {BRIDGESQUAD_CONFIG, self.policy.candidate_config}


class RegisteredObservation(HostObservation):
    def __init__(self, runner, policy):
        if not isinstance(policy, ReleasePolicy):
            raise host.ActivationBlocked("Invalid registered observation policy")
        super().__init__(runner)
        self.policy = policy

    def observe(self):
        return self.policy.observe_release(self._container_rows())

    def callbacks_ready(self, callbacks):
        if not isinstance(callbacks, dict) or not callbacks:
            raise host.ActivationBlocked("Invalid registered callbacks")
        # Validate all destinations before making even the first request.
        pinned = self.policy.consumer.callbacks_for(
            {"environment": "staging", "consumers": dict.fromkeys(callbacks)})
        if pinned != callbacks:
            raise host.ActivationBlocked("Untrusted registered callback")
        return all(exact_callback(self._get("/login?app=" + app), expected)
                   for app, expected in sorted(pinned.items()))


def update_registered(project, previous, candidate, *, prepare, release_helper,
                      preflight, backup, vault_service, root=onboarding.ROOT):
    """Trusted in-process integration; not reachable from existing host dispatch."""
    policy = ReleasePolicy(project, root=root)
    policy.check_pair(previous, candidate)
    return host._update(
        previous, candidate, prepare=prepare, release_helper=release_helper,
        preflight=preflight, backup=backup, vault_service=vault_service,
        image_admitted=partial(host.verify_image, registered_policy=policy),
        lock=host.exclusive, check_shared=host.verify_shared_a1_containers,
        restore=host.require_atlas_restore_evidence, runner=host.observe_run,
        compose=partial(host.compose_run, registered_policy=policy),
        checkpoint=policy.checkpoint, pair_policy=policy.check_pair,
        activation=policy.activate,
        observation_factory=lambda runner: RegisteredObservation(runner, policy),
        custody_factory=lambda helper: RegisteredPrivateConfig(helper, policy),
        registered_policy=policy)
