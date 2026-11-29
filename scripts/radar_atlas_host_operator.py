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
from shared_a1_host_guard import verify_shared_a1_containers
from radar_atlas_activation import activate_radar, ActivationBlocked
from radar_atlas_connectivity import connectivity
from radar_atlas_host_observation import HostObservation, run as observe_run
from radar_atlas_private_config import PrivateConfig
from radar_identity_image_admission import verify_image
from identity_staging_bundle import service_config
from radar_atlas_release_pair import RadarCheckpoint, check_pair, _check_release, validate_compose

ROOT = Path("/etc/shadowops/identity-staging")
STATE = Path("/var/lib/shadowops/identity-staging")
COMPOSE = ["docker", "compose", "--project-directory", str(ROOT),
           "-f", str(ROOT / "atlas-compose.yaml")]
VAULT = re.compile(r"ocid1\.vault\.[A-Za-z0-9._-]{10,200}\Z")
CONFIG_COMMAND = ["config", "--format", "json"]
UP_COMMAND = ["up", "--detach", "--no-deps", "--wait", "--wait-timeout", "150",
              "--no-build", "--pull", "never", "--force-recreate", "identity"]


def compose_run(release, *, operation, executor=subprocess.run):
    _check_release(release)
    if operation not in ("config", "activate"):
        raise ActivationBlocked("Invalid fixed Compose operation")
    command = CONFIG_COMMAND if operation == "config" else UP_COMMAND
    try:
        result = executor(COMPOSE + command, capture_output=True, text=True,
                          timeout=45 if operation == "config" else 195,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "NO_PROXY": "*",
                               "IDENTITY_IMAGE_DIGEST": release["digest"],
                               "IDENTITY_ATLAS_SERVICE_CONFIG": release["config"]})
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
    """Run only under explicit caller authority; no caller-provided shell commands.

    The default image verifier checks GitHub signed build provenance.
    vault_service is a trusted callback which reads the existing staging bundle
    and derives service configuration in memory. image_admitted must independently
    verify the exact signed image/source identity, not just OCI labels.
    """
    check_pair(previous, candidate)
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
        observation = HostObservation(runner)
        if observation.observe() != previous:
            raise ActivationBlocked("Expected previous release differs")
        custody = PrivateConfig(prepare)
        active = custody.load(previous["config"])
        supplied = deepcopy(vault_service())

        def custody_ready():
            return vault_service() == supplied

        def restore_ready():
            restore(backup.private_config(), STATE)
            return True

        def probe(item):
            return connectivity(item, preflight=preflight, image_admitted=image_admitted,
                                runner=lambda args, timeout=120: runner(args, timeout=timeout))

        def activate(item):
            # Revalidate the exact fixed Compose policy immediately before up,
            # including rollback. No build, pull, tunnel or other service restart.
            validate_compose(compose(item, operation="config"), item)
            check_shared()
            compose(item, operation="activate")

        return activate_radar(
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
