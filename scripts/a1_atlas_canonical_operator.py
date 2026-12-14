"""Locked canonical activation adapter, deliberately without a CLI.

Only a future protected caller may supply actual custody and authenticated
consumer verification. Never install an alternate sudo or deployment path.
"""
from pathlib import Path
from copy import deepcopy
import json

import a1_atlas_binding_inventory as inventory
import a1_atlas_canonical_prepare as prepare
import a1_atlas_mounted_inode as mount
import a1_atlas_grants as grants
from a1_atlas_plan import desired, encoded
import identity_staging_atlas_canonical_release as canonical
from identity_staging_atlas_lock import exclusive
from identity_staging_atlas_admission import require_atlas_restore_evidence
from radar_atlas_host_operator import ROOT, STATE, compose_run
from radar_atlas_host_observation import HostObservation, run
from radar_identity_image_admission import verify_image
from shared_a1_host_guard import verify_shared_a1_containers
from identity_staging_atlas_activation import ActivationBlocked


class CanonicalObservation(HostObservation):
    def __init__(self, runner=run):
        super().__init__(runner, include_pawn_action=True)

    def observe(self):
        docker = ["docker", "--host", "unix:///var/run/docker.sock"]
        ids = self.runner(docker + ["ps", "-aq", "--no-trunc", "--filter",
            "label=com.docker.compose.project=" + inventory.PROJECT, "--filter",
            "label=com.docker.compose.service=identity"], timeout=20).splitlines()
        if len(ids) != 1 or len(ids[0]) != 64 or not inventory.ID.fullmatch(ids[0]):
            raise ActivationBlocked("Ambiguous Identity container")
        # Select only the metadata required by the existing release validator.
        fmt = ('{"Config":{"Image":{{json .Config.Image}},"Labels":{{json .Config.Labels}}},'
               '"State":{"Status":{{json .State.Status}},"Health":{"Status":{{json .State.Health.Status}}}},'
               '"HostConfig":{"PortBindings":{{json .HostConfig.PortBindings}}},'
               '"NetworkSettings":{"Networks":{{json .NetworkSettings.Networks}}},'
               '"Mounts":{{json .Mounts}}}')
        row = json.loads(self.runner(docker + ["inspect", "--type", "container",
                                             "--format", fmt, ids[0]], timeout=20))
        return canonical.observe_release([row])


def require(result, message):
    if result is not True:
        raise ActivationBlocked(message)


def matches(report, release):
    return (report.get("binding") == inventory.KNOWN[release["config"]]
            and report.get("image") == "ghcr.io/evilsysadmin/shadowops-identity@" + release["digest"]
            and report.get("revision") == release["source_sha"])


def compose(release, *, operation):
    return compose_run(release, operation=operation, include_canonical=True)


def reconcile(previous, candidate, *, manifest, registered, release_helper, backup,
              custody_ready, authenticated_journeys, preflight,
              lock=exclusive, checkpoint=canonical.CanonicalCheckpoint,
              observer_factory=CanonicalObservation, load=prepare.strict_load,
              mount_audit=mount.audit, grants_audit=None,
              image_admitted=None, restore=require_atlas_restore_evidence,
              check_shared=verify_shared_a1_containers, compose_action=compose):
    """Reuse fixed host actions under the shared lock; no new authority.

    Required callbacks must verify CURRENT trusted evidence, not booleans
    from a plan or operator-supplied receipt. Custody verifies the full
    snapshot against approved Vault custody. Authenticated journeys verify
    every currently configured consumer, including rollback. Preflight
    validates each exact private config using the existing admitted image.
    """
    previous, candidate = deepcopy(previous), deepcopy(candidate)
    desired(manifest)
    canonical.check_pair(previous, candidate)
    if not all(callable(fn) for fn in (custody_ready, authenticated_journeys, preflight)):
        raise ActivationBlocked("Independent custody, preflight and journeys required")
    if image_admitted is None:
        # Same immutable image on both sides; old policy already admits this
        # exact predecessor. Never substitute a different image.
        image_admitted = lambda item: verify_image(item, include_pawn_action=True)
    if grants_audit is None:
        grants_audit = lambda: grants.audit(lambda: mount.observe()[0], load, registered)

    with lock(STATE):
        prepare.pending_clear(STATE)
        release_helper.root_file(STATE / "atlas-active", private=True)
        release_helper.root_file(ROOT / "atlas-compose.yaml")
        journal = checkpoint(STATE)
        check_shared()
        observer = observer_factory()
        current = observer.observe()
        if current not in (previous, candidate):
            raise ActivationBlocked("Unexpected active release")
        canonical.verify_equivalent_configs(previous, candidate, load=load, registered=registered)
        active = load(Path(previous["config"]))
        snapshot = encoded(active)
        audiences = tuple(sorted(active["consumers"]))

        def configs_match():
            return all(encoded(load(Path(item["config"]))) == snapshot
                       for item in (previous, candidate))

        def verify(item):
            proof = mount_audit()
            if (not matches(proof, item) or proof.get("mounted_inode_matches_host") is not True
                    or observer.observe() != item or observer.public_sha() != item["source_sha"]
                    or not configs_match()):
                return False
            roles = grants_audit()
            if (not matches(roles, item)
                    or roles.get("host_config_runtime_grants_verified") is not True
                    or roles.get("host_config_inventory_grants_verified") is not True):
                return False
            if authenticated_journeys(deepcopy(item), audiences) is not True:
                return False
            final_mount = mount_audit()
            return (matches(final_mount, item)
                    and final_mount.get("mounted_inode_matches_host") is True
                    and observer.observe() == item and configs_match())

        def admission(_old, _new):
            require(configs_match(), "Private config changed")
            restore(backup.private_config(), STATE)
            require(image_admitted(deepcopy(previous)), "Signed image admission denied")
            require(custody_ready(deepcopy(active)), "Vault custody not proven")
            for item in (previous, candidate):
                canonical.validate_compose(compose_action(item, operation="config"), item)
                require(preflight(deepcopy(item)), "Exact config preflight denied")
            require(verify(current), "Existing release not proven")
            restore(backup.private_config(), STATE)
            require(custody_ready(deepcopy(active)), "Vault custody changed")
            require(observer.observe() == current and configs_match(), "Release changed before transition")
            return True

        def activate(item):
            require(configs_match(), "Private config changed")
            check_shared()
            canonical.validate_compose(compose_action(item, operation="config"), item)
            compose_action(item, operation="activate")

        if current == candidate:
            require(admission(previous, candidate), "Canonical admission denied")
            return {"status": "canonical-already-verified", "activation_performed": False,
                    "source_sha": candidate["source_sha"], "digest": candidate["digest"]}
        canonical.guarded_release(previous, candidate, journal=journal, activate=activate,
                                  verify=verify, load=load, registered=registered, admission=admission)
        return {"status": "canonical-verified", "activation_performed": True,
                "source_sha": candidate["source_sha"], "digest": candidate["digest"]}
