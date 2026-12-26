"""Assemble the Radar Atlas host operator without exposing a CLI or authority.

A future protected caller supplies independently authenticated image admission,
existing reviewed host helpers and explicit authorization. No auto-deploy.
"""
import json
import re
from copy import deepcopy
from pathlib import Path
import subprocess

from identity_staging_atlas_lock import exclusive
from identity_staging_atlas_admission import require_atlas_restore_evidence
from identity_staging_backup import BackupError
from shared_a1_host_guard import verify_shared_a1_containers
from radar_atlas_activation import activate_radar, ActivationBlocked, ORIGINS
from identity_staging_atlas_activation import activate_consumer
from identity_staging_atlas_consumer_config import candidate_config
from identity_staging_atlas_release_pair import (
    check_tactical_pair, guarded_tactical_release, TacticalReleaseCheckpoint,
)
from identity_staging_atlas_transition import TACTICAL_CONFIG
from radar_atlas_connectivity import connectivity
from radar_atlas_host_observation import HostObservation, run as observe_run
from radar_atlas_private_config import PrivateConfig
from radar_identity_image_admission import verify_image
from identity_staging_bundle import service_config
from radar_atlas_release_pair import RadarCheckpoint, check_pair, _check_release, validate_compose
import identity_staging_atlas_bridgesquad_release as bridge
import identity_staging_atlas_pawn_action_release as pawn

ROOT = Path("/etc/shadowops/identity-staging")
STATE = Path("/var/lib/shadowops/identity-staging")
COMPOSE = ["docker", "compose", "--project-directory", str(ROOT),
           "-f", str(ROOT / "atlas-compose.yaml")]
VAULT = re.compile(r"ocid1\.vault\.[A-Za-z0-9._-]{10,200}\Z")
CONFIG_COMMAND = ["config", "--format", "json"]
UP_COMMAND = ["up", "--detach", "--no-deps", "--wait", "--wait-timeout", "150",
              "--no-build", "--pull", "never", "--force-recreate", "identity"]


def compose_run(release, *, operation, executor=subprocess.run, include_bridgesquad=False, include_pawn_action=False,
                include_canonical=False, registered_policy=None):
    if registered_policy is not None:
        from project_registered_identity_transition import ReleasePolicy
        if not isinstance(registered_policy, ReleasePolicy) or include_bridgesquad or include_pawn_action or include_canonical:
            raise ActivationBlocked("Untrusted registered release policy")
        registered_policy.check_release(release)
    elif include_canonical:
        # Legacy installed operators do not need the new optional module.
        from identity_staging_atlas_canonical_release import check_release
        check_release(release)
    else:
        (pawn.check_release if include_pawn_action else bridge.check_release if include_bridgesquad else _check_release)(release)
    config_source = (str(registered_policy.config_path(release)) if registered_policy is not None
                     else release["config"])
    if operation not in ("config", "activate"):
        raise ActivationBlocked("Invalid fixed Compose operation")
    command = CONFIG_COMMAND if operation == "config" else UP_COMMAND
    try:
        result = executor(COMPOSE + command, capture_output=True, text=True,
                          timeout=45 if operation == "config" else 195,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "NO_PROXY": "*",
                               "IDENTITY_IMAGE_DIGEST": release["digest"],
                               "IDENTITY_ATLAS_SERVICE_CONFIG": config_source})
    except (OSError, subprocess.SubprocessError):
        raise ActivationBlocked("Fixed Compose operation unavailable") from None
    if result.returncode or not isinstance(result.stdout, str) or len(result.stdout) > 1048576:
        raise ActivationBlocked("Fixed Compose operation failed")
    if operation == "config":
        return json.loads(result.stdout)


def update(previous, candidate, *, prepare, release_helper, preflight, backup,
           vault_service, image_admitted=verify_image, lock=exclusive, check_shared=verify_shared_a1_containers,
           restore=require_atlas_restore_evidence, runner=observe_run,
           compose=compose_run, checkpoint=RadarCheckpoint):
    return _update(previous, candidate, prepare=prepare, release_helper=release_helper,
                   preflight=preflight, backup=backup, vault_service=vault_service,
                   image_admitted=image_admitted, lock=lock, check_shared=check_shared,
                   restore=restore, runner=runner, compose=compose, checkpoint=checkpoint,
                   pair_policy=check_pair, activation=activate_radar,
                   observation_factory=HostObservation, custody_factory=PrivateConfig)


def lifecycle_restore_mode(active,state=STATE):
    from identity_staging_atlas_admission import lifecycle_exposed
    marker=lifecycle_exposed(state)
    if not isinstance(active,dict):raise ActivationBlocked("Private lifecycle config required")
    enabled=active.get("admin_lifecycle_enabled",False)
    writer=active.get("admin_lifecycle_mongo_uri","")
    if marker:
        if enabled is not True or not writer or active.get("mongo_privilege_mode","")!="":
            raise ActivationBlocked("Lifecycle exposure requires reviewed active scoped runtime")
        return True
    if enabled or writer:
        raise ActivationBlocked("Lifecycle transition requires reconciliation")
    return False


def verify_lifecycle_timer_units():
    """Compare exact installed systemd unit bytes to the root-owned checkout."""
    from identity_staging_host_catalog import trusted_catalog_root
    from identity_staging_registered_reader_policy import read_installed
    root=trusted_catalog_root()
    if root!=Path("/opt/shadowops-infra"):return False
    for suffix in ("service","timer"):
        source=f"host/identity-atlas-staging-backup-v3.{suffix}"
        installed=f"/etc/systemd/system/identity-atlas-staging-backup-v3.{suffix}"
        result=subprocess.run(["/usr/bin/git","--no-optional-locks","-C",str(root),
            "-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","show","HEAD:"+source],
            capture_output=True,timeout=20,env={"PATH":"/usr/bin:/bin","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null"})
        if result.returncode or len(result.stdout)>65536 or read_installed(installed,"644")!=result.stdout:return False
    return True


def lifecycle_timer_ready(executor=subprocess.run,unit_check=verify_lifecycle_timer_units):
    try:
        if unit_check() is not True:return False
        for suffix in ("service","timer"):
            name=f"identity-atlas-staging-backup-v3.{suffix}"
            result=executor(["/usr/bin/systemctl","show",name,"--no-pager","--all",
                "--property=FragmentPath,DropInPaths,ActiveState,UnitFileState"],
                capture_output=True,text=True,timeout=10,env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin"})
            if result.returncode!=0 or not isinstance(result.stdout,str) or len(result.stdout)>4096:return False
            items=[line.split("=",1) for line in result.stdout.splitlines()]
            if len(items)!=4 or any(len(row)!=2 for row in items):return False
            values=dict(items)
            if set(values)!={"FragmentPath","DropInPaths","ActiveState","UnitFileState"} or values["DropInPaths"]!="":
                return False
            if values["FragmentPath"]!="/etc/systemd/system/"+name:return False
            if suffix=="timer" and (values["UnitFileState"]!="enabled" or values["ActiveState"]!="active"):return False
        return True
    except Exception:
        return False


def _update(previous, candidate, *, prepare, release_helper, preflight, backup,
            vault_service, image_admitted, lock, check_shared, restore, runner,
            compose, checkpoint, pair_policy, activation, observation_factory, custody_factory,
            include_bridgesquad=False, include_pawn_action=False, registered_policy=None):
    """Run only under explicit caller authority; no caller-provided shell commands.

    The default image verifier checks GitHub signed build provenance.
    vault_service is a trusted callback which reads the existing staging bundle
    and derives service configuration in memory. image_admitted must independently
    verify the exact signed image/source identity, not just OCI labels.
    """
    pair_policy(previous, candidate)
    if not callable(image_admitted) or not callable(vault_service):
        raise ActivationBlocked("Independent admission and custody required")
    with lock(STATE):
        prepare.trusted_dir(ROOT)
        prepare.trusted_dir(STATE)
        release_helper.root_file(STATE / "atlas-active", private=True)
        release_helper.root_file(ROOT / "atlas-compose.yaml")
        journal = checkpoint(STATE)
        if journal.path.exists() or journal.path.is_symlink():
            raise ActivationBlocked("Pending Atlas transition")
        check_shared()
        observation = observation_factory(runner)
        if observation.observe() != previous:
            raise ActivationBlocked("Expected previous release differs")
        custody = custody_factory(prepare)
        active = custody.load(previous["config"])
        use_v3=lifecycle_restore_mode(active,STATE)
        supplied = deepcopy(vault_service())

        def custody_ready():
            return vault_service() == supplied

        restore_checked = False

        def restore_ready():
            nonlocal restore_checked
            if use_v3:
                from identity_staging_atlas_backup_v3 import require_installed_v3_restore
                if not lifecycle_timer_ready():
                    raise ActivationBlocked("Lifecycle backup timer not verified")
                require_installed_v3_restore(active,STATE)
                return True
            # Only the initial admission may renew the receipt. The final
            # gate remains read-only and refuses any changed/expired evidence.
            if not restore_checked:
                try:
                    restore(backup.private_config(), STATE)
                except BackupError:
                    outcome = backup.ensure_restore_locked()
                    if outcome not in ("reused", "refreshed"):
                        raise ActivationBlocked("Restore refresh not verified")
                    restore(backup.private_config(), STATE)
                    print("IDENTITY_ATLAS_RESTORE_EVIDENCE " + outcome, flush=True)
                else:
                    print("IDENTITY_ATLAS_RESTORE_EVIDENCE reused", flush=True)
                restore_checked = True
            else:
                restore(backup.private_config(), STATE)
            return True

        def probe(item):
            options = ({"registered_policy": registered_policy} if registered_policy is not None else
                       {"include_pawn_action": True} if include_pawn_action else
                       {"include_bridgesquad": True} if include_bridgesquad else {})
            return connectivity(item, preflight=preflight, image_admitted=image_admitted,
                                runner=lambda args, timeout=120: runner(args, timeout=timeout), **options)

        def activate(item):
            # Revalidate the exact fixed Compose policy immediately before up,
            # including rollback. No build, pull, tunnel or other service restart.
            policy = (registered_policy.validate_compose if registered_policy is not None else
                      pawn.validate_compose if include_pawn_action else bridge.validate_compose if include_bridgesquad else validate_compose)
            policy(compose(item, operation="config"), item)
            check_shared()
            compose(item, operation="activate")

        return activation(
            previous, candidate, active=active, vault_service=supplied,
            journal=journal, restore_ready=restore_ready, custody_ready=custody_ready,
            image_admitted=image_admitted,
            observe=observation.observe, public_sha=observation.public_sha,
            load_config=custody.load, stage_config=custody.stage,
            compose_config=lambda item: compose(item, operation="config"),
            preflight=probe, callbacks_ready=observation.callbacks_ready, activate=activate)

def update_from_vault(previous, candidate, *, vault, local_reader, **helpers):
    """Reuse the installed instance-principal reader under authorized custody."""
    if not isinstance(vault, str) or not VAULT.fullmatch(vault):
        raise ActivationBlocked("Invalid staging Vault reference")

    def current():
        try:
            config = service_config(local_reader.read_bundle(vault))
            if "cyberradar" not in config["consumers"]:
                raise ActivationBlocked("Radar custody not provisioned")
            return config
        except Exception:
            raise ActivationBlocked("Current Radar custody unavailable") from None

    return update(previous, candidate, vault_service=current, **helpers)

# Fixed reviewed policies, not user-supplied paths or shell commands.
TACTICAL_ORIGINS = {**ORIGINS, "tactical": "tactical"}


def _activate_tactical(previous, candidate, **kwargs):
    def derive(active, vault):
        return candidate_config(active, vault, audience="tactical",
                                registered=set(TACTICAL_ORIGINS), allow_dormant=True)

    def callbacks(config):
        consumers = config["consumers"]
        if not consumers or not set(consumers) <= set(TACTICAL_ORIGINS):
            raise ActivationBlocked("Unknown staging consumer")
        return {app: "https://staging." + TACTICAL_ORIGINS[app] +
                ".shadowops.dpdns.org/?shadowops=central" for app in consumers}

    return activate_consumer(previous, candidate, check_pair=check_tactical_pair,
                             candidate_config=derive, callbacks_for=callbacks,
                             validate_compose=validate_compose,
                             guarded_release=guarded_tactical_release, **kwargs)


def update_tactical(previous, candidate, *, prepare, release_helper, preflight, backup,
                    vault_service, image_admitted=verify_image, lock=exclusive,
                    check_shared=verify_shared_a1_containers,
                    restore=require_atlas_restore_evidence, runner=observe_run,
                    compose=compose_run, checkpoint=TacticalReleaseCheckpoint):
    """Reviewed Tactical adapter, sharing the existing locked host sequence."""
    return _update(previous, candidate, prepare=prepare, release_helper=release_helper,
                   preflight=preflight, backup=backup, vault_service=vault_service,
                   image_admitted=image_admitted, lock=lock, check_shared=check_shared,
                   restore=restore, runner=runner, compose=compose, checkpoint=checkpoint,
                   pair_policy=check_tactical_pair, activation=_activate_tactical,
                   observation_factory=lambda runner: HostObservation(runner, include_tactical=True),
                   custody_factory=lambda prepare: PrivateConfig(prepare, candidate_source=TACTICAL_CONFIG))


def _activate_bridgesquad(previous, candidate, **kwargs):
    def callbacks(config):
        consumers = config["consumers"]
        if not consumers or not set(consumers) <= set(bridge.STAGING_ORIGINS):
            raise ActivationBlocked("Unknown staging consumer")
        return {app: "https://staging." + bridge.STAGING_ORIGINS[app] +
                ".shadowops.dpdns.org/?shadowops=central" for app in consumers}

    return activate_consumer(previous, candidate, check_pair=bridge.check_pair,
                             candidate_config=bridge.candidate_config, callbacks_for=callbacks,
                             validate_compose=bridge.validate_compose,
                             guarded_release=bridge.guarded_release, **kwargs)


def _bridge_image(release):
    return verify_image(release, include_bridgesquad=True)


def _bridge_compose(release, *, operation):
    return compose_run(release, operation=operation, include_bridgesquad=True)


def update_bridgesquad(previous, candidate, *, prepare, release_helper, preflight, backup,
                       vault_service, image_admitted=_bridge_image, lock=exclusive,
                       check_shared=verify_shared_a1_containers,
                       restore=require_atlas_restore_evidence, runner=observe_run,
                       compose=_bridge_compose, checkpoint=bridge.BridgeSquadCheckpoint):
    """Fixed Bridge Squad adapter using the same locked, verified host sequence."""
    return _update(previous, candidate, prepare=prepare, release_helper=release_helper,
                   preflight=preflight, backup=backup, vault_service=vault_service,
                   image_admitted=image_admitted, lock=lock, check_shared=check_shared,
                   restore=restore, runner=runner, compose=compose, checkpoint=checkpoint,
                   pair_policy=bridge.check_pair, activation=_activate_bridgesquad,
                   observation_factory=lambda runner: HostObservation(runner, include_bridgesquad=True),
                   custody_factory=lambda prepare: PrivateConfig(prepare, candidate_source=bridge.BRIDGESQUAD_CONFIG),
                   include_bridgesquad=True)


def _activate_pawn_action(previous, candidate, **kwargs):
    def callbacks(config):
        consumers = config["consumers"]
        if not consumers or not set(consumers) <= set(pawn.STAGING_ORIGINS):
            raise ActivationBlocked("Unknown staging consumer")
        return {app: "https://staging." + pawn.STAGING_ORIGINS[app] +
                ".shadowops.dpdns.org/?shadowops=central" for app in consumers}

    return activate_consumer(previous, candidate, check_pair=pawn.check_pair,
                             candidate_config=pawn.candidate_config, callbacks_for=callbacks,
                             validate_compose=pawn.validate_compose,
                             guarded_release=pawn.guarded_release, **kwargs)


def _pawn_image(release):
    return verify_image(release, include_pawn_action=True)


def _pawn_compose(release, *, operation):
    return compose_run(release, operation=operation, include_pawn_action=True)


def update_pawn_action(previous, candidate, *, prepare, release_helper, preflight, backup,
                       vault_service, image_admitted=_pawn_image, lock=exclusive,
                       check_shared=verify_shared_a1_containers,
                       restore=require_atlas_restore_evidence, runner=observe_run,
                       compose=_pawn_compose, checkpoint=pawn.PawnActionCheckpoint):
    """Same signed image, one additional consumer, unchanged Atlas custody."""
    return _update(previous, candidate, prepare=prepare, release_helper=release_helper,
                   preflight=preflight, backup=backup, vault_service=vault_service,
                   image_admitted=image_admitted, lock=lock, check_shared=check_shared,
                   restore=restore, runner=runner, compose=compose, checkpoint=checkpoint,
                   pair_policy=pawn.check_pair, activation=_activate_pawn_action,
                   observation_factory=lambda runner: HostObservation(runner, include_pawn_action=True),
                   custody_factory=lambda prepare: PrivateConfig(prepare, candidate_source=pawn.PAWN_CONFIG),
                   include_pawn_action=True)


def check_image_pair(previous, candidate):
    """Image-only release over a known legacy Atlas mount, not a consumer activation."""
    pawn.check_release(previous)
    pawn.check_release(candidate)
    if (previous["config"] != candidate["config"]
            or previous["digest"] == candidate["digest"]
            or previous["source_sha"] == candidate["source_sha"]):
        raise ActivationBlocked("Distinct image and unchanged active config required")


class ImageCheckpoint(pawn.PawnActionCheckpoint):
    _check_digests = staticmethod(check_image_pair)


def unchanged_image_config(active, supplied):
    from identity_staging_atlas_consumer_config import _consumers, DATABASE_FIELDS
    from identity_staging_atlas import _connection
    known = frozenset(pawn.STAGING_ORIGINS)
    if (any(not isinstance(item, dict) or item.get("environment") != "staging"
            or "registered_origins" in item for item in (active, supplied))
            or active.get("mongo_privilege_mode") != "database-scoped"
            or active.get("mongo_ca_pem") != ""):
        raise ActivationBlocked("Legacy Atlas custody required")
    old, new = _consumers(active, known), _consumers(supplied, known)
    if not set(old) <= set(new) or any(new[k] != v for k, v in old.items()):
        raise ActivationBlocked("Active consumer custody differs")
    excluded = DATABASE_FIELDS | {"consumers"}
    if ({k: v for k, v in active.items() if k not in excluded}
            != {k: v for k, v in supplied.items() if k not in excluded}):
        raise ActivationBlocked("Non-database custody changed")
    app_host, app_user = _connection(active.get("mongo_uri"))
    inv_host, inv_user = _connection(active.get("admin_inventory_mongo_uri"))
    if app_host != inv_host or app_user == inv_user:
        raise ActivationBlocked("Independent same-cluster Atlas users required")
    return deepcopy(active)


def image_callbacks(config):
    consumers = config["consumers"]
    if not consumers or not set(consumers) <= set(pawn.STAGING_ORIGINS):
        raise ActivationBlocked("Unknown staging consumer")
    return {app: "https://staging." + pawn.STAGING_ORIGINS[app] +
            ".shadowops.dpdns.org/?shadowops=central" for app in consumers}


def activate_image_only(previous, candidate, **kwargs):
    from identity_staging_atlas_release_pair import _guarded_pair
    def guard(old, new, *, journal, activate, verify):
        check_image_pair(old, new)
        if not isinstance(journal, ImageCheckpoint):
            raise ActivationBlocked("Image checkpoint required")
        return _guarded_pair(old, new, journal=journal, activate=activate, verify=verify)

    # Shared activation performs the usual preflight and rollback. Replace
    # creation-only staging with an equality check: never write the active file.
    def retain(path, config):
        if path != previous["config"] or kwargs["load_config"](path) != config:
            raise ActivationBlocked("Active config changed")
    kwargs["stage_config"] = retain
    return activate_consumer(previous, candidate, check_pair=check_image_pair,
                             candidate_config=unchanged_image_config, callbacks_for=image_callbacks,
                             validate_compose=pawn.validate_compose, guarded_release=guard, **kwargs)


def upgrade_active_image(old_sha, old_digest, new_sha, new_digest, *, prepare, release_helper,
                         preflight, backup, local_reader, vault=None, lock=exclusive,
                         check_shared=verify_shared_a1_containers, restore=require_atlas_restore_evidence,
                         runner=observe_run):
    """Explicit image-only upgrade, retaining the exact observed legacy Atlas config.

    A future registered-path upgrade needs its own reviewed catalog-aware
    reader policy. This route cannot add audiences or alter the mounted file.
    """
    from identity_staging_atlas_release_pair import SHA
    from identity_staging_atlas_transition import DIGEST
    if (not all(isinstance(x, str) and SHA.fullmatch(x) for x in (old_sha, new_sha))
            or not all(isinstance(x, str) and DIGEST.fullmatch(x) for x in (old_digest, new_digest))
            or old_sha == new_sha or old_digest == new_digest):
        raise ActivationBlocked("Distinct immutable image pair required")
    observation = HostObservation(runner, include_pawn_action=True)
    observed = observation.observe()
    previous = {**observed, "source_sha": old_sha, "digest": old_digest}
    candidate = {**previous, "source_sha": new_sha, "digest": new_digest}
    check_image_pair(previous, candidate)
    if observed != previous:
        raise ActivationBlocked("Expected previous release differs")
    if vault is None:
        vault = local_reader.discover_staging_vault()
    if (not isinstance(vault, str) or not VAULT.fullmatch(vault)
            or not vault.startswith("ocid1.vault.oc1.eu-frankfurt-1.")):
        raise ActivationBlocked("Staging Vault discovery blocked")
    # An explicitly reviewed locator does not grant any OCI permission.
    # The same instance-principal CURRENT read and exact active-custody
    # comparison remain mandatory before the image-only transition.
    # Use legacy reader while this is a legacy mount. Any unknown custody
    # blocks safely; the new consumer must be provisioned after this upgrade.
    def current():
        return service_config(local_reader.read_bundle(vault))
    return _update(previous, candidate, prepare=prepare, release_helper=release_helper,
                   preflight=preflight, backup=backup, vault_service=current,
                   image_admitted=_pawn_image, lock=lock, check_shared=check_shared,
                   restore=restore, runner=runner, compose=_pawn_compose,
                   checkpoint=ImageCheckpoint, pair_policy=check_image_pair, activation=activate_image_only,
                   observation_factory=lambda active_runner: HostObservation(active_runner, include_pawn_action=True),
                   custody_factory=lambda helper: PrivateConfig(helper, candidate_source=pawn.PAWN_CONFIG),
                   include_pawn_action=True)


def upgrade_registered_portal_image(old_sha, old_digest, new_sha, new_digest, **helpers):
    """Retain the existing portal-only entrypoint."""
    return upgrade_registered_image("universe-portal", old_sha, old_digest, new_sha, new_digest, **helpers)


def upgrade_registered_image(project, old_sha, old_digest, new_sha, new_digest, *, root,
                             prepare, release_helper, preflight, backup, vault_service,
                             lock=exclusive, check_shared=verify_shared_a1_containers,
                             restore=require_atlas_restore_evidence, runner=observe_run):
    """Image-only upgrade on the exact active mount of a reviewed project.

    The guarded update compares the observed live release with this exact
    registered path before any mutation; an older active audience alone is
    insufficient. No config, consumer, database or production changes.
    """
    from project_registered_identity_transition import ReleasePolicy
    policy = ReleasePolicy(project, root=root)
    # Validate the immutable pair before any host observation.
    placeholder = {"config": policy.candidate_config, "source_sha": old_sha, "digest": old_digest}
    policy.check_image_pair(placeholder, {**placeholder, "source_sha": new_sha, "digest": new_digest})
    from project_registered_identity_transition import INVITE_CONFIG, LIFECYCLE_ENABLED_CONFIG
    # The normal registered mount is project-specific. Invitation activation
    # uses a fixed shared mount, which may be retained by an explicit upgrade.
    observed = HostObservation(runner, registered_policy=policy).observe()
    if observed["config"] not in (policy.candidate_config, INVITE_CONFIG, LIFECYCLE_ENABLED_CONFIG):
        raise ActivationBlocked("Expected previous release differs")
    previous = {"config": observed["config"], "source_sha": old_sha, "digest": old_digest}
    if observed != previous:
        raise ActivationBlocked("Expected previous release differs")
    candidate = {**previous, "source_sha": new_sha, "digest": new_digest}
    policy.check_image_pair(previous, candidate)
    return _update(previous, candidate, prepare=prepare, release_helper=release_helper,
                   preflight=preflight, backup=backup, vault_service=vault_service,
                   image_admitted=lambda item: verify_image(item, registered_policy=policy),
                   lock=lock, check_shared=check_shared, restore=restore, runner=runner,
                   compose=lambda item, *, operation: compose_run(item, operation=operation,
                                                                  registered_policy=policy),
                   checkpoint=policy.image_checkpoint, pair_policy=policy.check_image_pair,
                   activation=policy.activate_image,
                   observation_factory=lambda active_runner: HostObservation(active_runner, registered_policy=policy),
                   custody_factory=lambda helper: PrivateConfig(helper, candidate_source=policy.candidate_config,
                                                                registered_policy=policy),
                   registered_policy=policy)


def reconcile_registration_invite(source_sha, digest, *, root, prepare, release_helper,
                                  preflight, backup, vault_service, lock=exclusive,
                                  check_shared=verify_shared_a1_containers,
                                  restore=require_atlas_restore_evidence, runner=observe_run):
    """Initial invite activation, staging only, same signed live image."""
    from identity_staging_invite_activation import InviteReleasePolicy, FIELD, initial_invitation_transition
    policy = InviteReleasePolicy(root=root)
    observation = HostObservation(runner, registered_policy=policy)
    previous = observation.observe()
    if previous["source_sha"] != source_sha or previous["digest"] != digest:
        raise ActivationBlocked("Expected previous release differs")
    custody = PrivateConfig(prepare, candidate_source=policy.candidate_config, registered_policy=policy)
    admitted = lambda item: verify_image(item, registered_policy=policy)
    with lock(STATE):
        prepare.trusted_dir(ROOT)
        prepare.trusted_dir(STATE)
        journal = policy.checkpoint(STATE)
        if journal.path.exists() or journal.path.is_symlink():
            raise ActivationBlocked("Pending Atlas transition")
        check_shared()
        # Idempotent success is read-only and requires exact live custody,
        # image attestation, public release and every active callback.
        if observation.observe() != previous:
            raise ActivationBlocked("Expected previous release differs")
        active = custody.load(previous["config"])
        supplied = deepcopy(vault_service())
        if FIELD in active:
            if (not supplied.get(FIELD) or supplied.get(FIELD) != active[FIELD]
                    or policy.unchanged_image_config(active, supplied) != active
                    or admitted(previous) is not True
                    or observation.public_sha() != source_sha
                    or observation.callbacks_ready(policy.consumer.callbacks_for(active)) is not True
                    or observation.observe() != previous
                    or custody.load(previous["config"]) != active
                    or vault_service() != supplied):
                raise ActivationBlocked("Existing invitation configuration differs")
            return {"status": "already-configured-callbacks-verified",
                    "source_sha": source_sha, "digest": digest}
    candidate = initial_invitation_transition(previous, source_sha, digest, policy=policy)
    # _update reacquires the same lock, reobserves exact release, verifies
    # immutable config and rollback/restore evidence before any activation.
    result = _update(previous, candidate, prepare=prepare, release_helper=release_helper,
        preflight=preflight, backup=backup, vault_service=vault_service,
        image_admitted=admitted, lock=lock, check_shared=check_shared, restore=restore, runner=runner,
        compose=lambda item, *, operation: compose_run(item, operation=operation, registered_policy=policy),
        checkpoint=policy.checkpoint, pair_policy=policy.check_pair,
        activation=policy.activate, registered_policy=policy,
        observation_factory=lambda active_runner: HostObservation(active_runner, registered_policy=policy),
        custody_factory=lambda helper: PrivateConfig(helper, candidate_source=policy.candidate_config,
                                                      registered_policy=policy))
    return {**result, "status": "activated"}


def update_registered(project, previous, candidate, *, root, prepare, release_helper, preflight, backup,
                      vault_service, lock=exclusive, check_shared=verify_shared_a1_containers,
                      restore=require_atlas_restore_evidence, runner=observe_run):
    """Use the shared guarded transition for an independently registered project.

    A future root-only caller must supply a trusted reviewed catalog and custody.
    This function is not itself an operator entrypoint.
    """
    from project_registered_identity_transition import ReleasePolicy
    policy = ReleasePolicy(project, root=root)
    return _update(previous, candidate, prepare=prepare, release_helper=release_helper,
                   preflight=preflight, backup=backup, vault_service=vault_service,
                   image_admitted=lambda item: verify_image(item, registered_policy=policy),
                   lock=lock, check_shared=check_shared, restore=restore, runner=runner,
                   compose=lambda item, *, operation: compose_run(item, operation=operation, registered_policy=policy),
                   checkpoint=policy.checkpoint, pair_policy=policy.check_pair, activation=policy.activate,
                   observation_factory=lambda active_runner: HostObservation(active_runner, registered_policy=policy),
                   custody_factory=lambda helper: PrivateConfig(helper, candidate_source=policy.candidate_config,
                                                                registered_policy=policy),
                   registered_policy=policy)


def reconcile_registered(project, *, root, prepare, release_helper, preflight, backup,
                         vault_service, lock=exclusive, check_shared=verify_shared_a1_containers,
                         restore=require_atlas_restore_evidence, runner=observe_run,
                         verify_only=False, expected_release=None):
    """Discover the exact config-only transition using the shared locked operator.

    Trusted root/custody and operator authority remain caller responsibilities.
    No caller-supplied release path or digest, no new Vault write or CLI.
    """
    from project_registered_identity_transition import ReleasePolicy, SHA, DIGEST
    policy = ReleasePolicy(project, root=root)
    if not callable(vault_service) or type(verify_only) is not bool:
        raise ActivationBlocked("Independent custody and explicit mode required")
    if expected_release is not None:
        if (not isinstance(expected_release, tuple) or len(expected_release) != 2
                or any(not isinstance(value, str) for value in expected_release)
                or not SHA.fullmatch(expected_release[0]) or not DIGEST.fullmatch(expected_release[1])):
            raise ActivationBlocked("Exact registered release required")
    with lock(STATE):
        prepare.trusted_dir(ROOT)
        prepare.trusted_dir(STATE)
        release_helper.root_file(STATE / "atlas-active", private=True)
        release_helper.root_file(ROOT / "atlas-compose.yaml")
        journal = policy.checkpoint(STATE)
        if journal.path.exists() or journal.path.is_symlink():
            raise ActivationBlocked("Pending Atlas transition")
        check_shared()
        observation = HostObservation(runner, registered_policy=policy)
        previous = observation.observe()
        policy.check_release(previous)
        if expected_release is not None and (previous["source_sha"], previous["digest"]) != expected_release:
            raise ActivationBlocked("Expected previous release differs")
        custody = PrivateConfig(prepare, candidate_source=policy.candidate_config,
                                registered_policy=policy)
        active = custody.load(previous["config"])
        if expected_release is not None:
            # The delegated path is explicitly post-lifecycle-v3. Even an
            # idempotent no-op must verify the live safety fence and restore.
            from identity_staging_atlas_backup_v3 import require_installed_v3_restore
            if not lifecycle_restore_mode(active, STATE) or not lifecycle_timer_ready():
                raise ActivationBlocked("Lifecycle backup timer not verified")
            require_installed_v3_restore(active, STATE)
        supplied = deepcopy(vault_service())
        audience = policy.consumer.audience
        callbacks = policy.consumer.callbacks_for(active)
        if audience in callbacks:
            # A later registered release may already include this audience.
            # Re-derive it without the selected proof to check exact custody,
            # without changing its current config path or rotating anything.
            without = deepcopy(active)
            del without["consumers"][audience]
            origins = without.get("registered_origins", {})
            origins.pop(audience, None)
            if not origins:
                without.pop("registered_origins", None)
            if policy.consumer.candidate_config(without, supplied) != active:
                raise ActivationBlocked("Consumer custody differs")
            if (not verify_image(previous, registered_policy=policy)
                    or observation.public_sha() != previous["source_sha"]
                    or observation.callbacks_ready(callbacks) is not True
                    or observation.observe() != previous
                    or custody.load(previous["config"]) != active
                    or vault_service() != supplied):
                raise ActivationBlocked("Existing registered release not proven")
            return {"status": "already-configured-callbacks-verified",
                    "source_sha": previous["source_sha"], "digest": previous["digest"],
                    "activation_performed": False, "authenticated_gameplay": "not-verified"}
        if verify_only:
            raise ActivationBlocked("Consumer not active")
        candidate = {**previous, "config": policy.candidate_config}
        policy.check_pair(previous, candidate)
        policy.consumer.candidate_config(active, supplied)
    # The existing transition reacquires the lock, verifies the exact observed
    # predecessor, re-reads custody and repeats restore/image/rollback gates.
    result = update_registered(project, previous, candidate, root=root, prepare=prepare,
                               release_helper=release_helper, preflight=preflight, backup=backup,
                               vault_service=vault_service, lock=lock, check_shared=check_shared,
                               restore=restore, runner=runner)
    return {**result, "status": "activated", "activation_performed": True,
            "authenticated_gameplay": "not-verified"}


def update_project(project, previous, candidate, **kwargs):
    """Select an explicitly reviewed adapter; never infer authority from a name."""
    operators = {"cyberradar": update, "tactical-shadowops": update_tactical,
                 "bridgesquad": update_bridgesquad, "pawn-action": update_pawn_action}
    if not isinstance(project, str) or project not in operators:
        raise ActivationBlocked("No reviewed staging operator for project")
    return operators[project](previous, candidate, **kwargs)

def update_project_from_vault(project, previous, candidate, *, vault, local_reader, **helpers):
    """Reuse the reviewed custody reader; select only an admitted project."""
    if project == "cyberradar":
        return update_from_vault(previous, candidate, vault=vault, local_reader=local_reader, **helpers)
    audiences = {"tactical-shadowops": "tactical", "bridgesquad": "bridgesquad", "pawn-action": "pawn-action"}
    if not isinstance(project, str) or project not in audiences:
        raise ActivationBlocked("No reviewed staging operator for project")
    if not isinstance(vault, str) or not VAULT.fullmatch(vault):
        raise ActivationBlocked("Invalid staging Vault reference")

    def current():
        try:
            config = service_config(local_reader.read_bundle(vault))
            if audiences[project] not in config["consumers"]:
                raise ActivationBlocked("Requested staging custody not provisioned")
            return config
        except Exception:
            raise ActivationBlocked("Current project custody unavailable") from None

    return update_project(project, previous, candidate, vault_service=current, **helpers)


def reconcile_project_from_vault(project, *, vault, local_reader, prepare,
                                 release_helper, preflight, backup,
                                 lock=exclusive, runner=observe_run,
                                 observation_factory=None, custody_factory=None,
                                 update=update_project_from_vault, verify_only=False):
    """Discover the current config-only pair; reuse the reviewed transition.

    Pawn Action is the first adapter. Unknown predecessors and projects are
    refused, not inferred. Discovery releases the lock before calling the
    existing update, which reacquires it and revalidates the exact predecessor
    and custody before writing. A healthy already-configured consumer is a no-op.
    """
    if project != "pawn-action":
        raise ActivationBlocked("No reviewed config-only reconciliation for project")
    if not isinstance(vault, str) or not VAULT.fullmatch(vault):
        raise ActivationBlocked("Invalid staging Vault reference")
    if observation_factory is None:
        observation_factory = lambda: HostObservation(runner, include_pawn_action=True)
    if custody_factory is None:
        custody_factory = lambda: PrivateConfig(prepare, candidate_source=pawn.PAWN_CONFIG)
    with lock(STATE):
        prepare.trusted_dir(ROOT)
        prepare.trusted_dir(STATE)
        release_helper.root_file(STATE / "atlas-active", private=True)
        release_helper.root_file(ROOT / "atlas-compose.yaml")
        journal = pawn.PawnActionCheckpoint(STATE)
        if journal.path.exists() or journal.path.is_symlink():
            raise ActivationBlocked("Pending Atlas transition")
        observation = observation_factory()
        previous = observation.observe()
        pawn.check_release(previous)
        custody = custody_factory()
        active = custody.load(previous["config"])
        supplied = service_config(local_reader.read_bundle(vault))
        if pawn.AUDIENCE in active.get("consumers", {}):
            # Reuse the same single-consumer derivation to prove that all
            # current non-database custody and proofs still match Vault.
            without = deepcopy(active)
            del without["consumers"][pawn.AUDIENCE]
            if pawn.candidate_config(without, supplied) != active:
                raise ActivationBlocked("Consumer custody differs")
            callbacks = {app: "https://staging." + pawn.STAGING_ORIGINS[app] +
                         ".shadowops.dpdns.org/?shadowops=central" for app in active["consumers"]}
            if (observation.public_sha() != previous["source_sha"]
                    or observation.callbacks_ready(callbacks) is not True
                    or observation.observe() != previous
                    or custody.load(previous["config"]) != active
                    or service_config(local_reader.read_bundle(vault)) != supplied):
                raise ActivationBlocked("Existing release not proven")
            return {"status": "already-configured-callbacks-verified",
                    "source_sha": previous["source_sha"], "digest": previous["digest"],
                    "activation_performed": False}
        if verify_only:
            raise ActivationBlocked("Consumer not active")
        candidate = {**previous, "config": pawn.PAWN_CONFIG}
        pawn.check_pair(previous, candidate)
        pawn.candidate_config(active, supplied)
    # Do not call the existing operator while holding its lock. It refuses a
    # changed release and repeats all admission, restore, custody and rollback gates.
    result = update(project, previous, candidate, vault=vault, local_reader=local_reader,
                    prepare=prepare, release_helper=release_helper,
                    preflight=preflight, backup=backup, lock=lock, runner=runner)
    return {**result, "status": "activated", "activation_performed": True}
