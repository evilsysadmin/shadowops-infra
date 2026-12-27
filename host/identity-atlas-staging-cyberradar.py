#!/opt/shadowops/oci-venv/bin/python -I
"""Explicit root-only staging Atlas transition. No delegated sudo or automation."""
import os
import re
import stat
import sys
import subprocess
from pathlib import Path
from importlib.machinery import SourceFileLoader
from importlib.util import spec_from_loader, module_from_spec

sys.dont_write_bytecode = True
LIB = Path("/usr/local/lib/shadowops")
SBIN = Path("/usr/local/sbin")
ROOT = "/etc/shadowops/identity-staging/"
PREDECESSORS = {"atlas": ROOT+"atlas-service.json",
                "snooker": ROOT+"atlas-snooker-service.json",
                "staradvs": ROOT+"atlas-staradvs-service.json"}
RADAR = ROOT+"atlas-cyberradar-service.json"
PROJECT_CANDIDATES = {"cyberradar": RADAR,
                      "tactical-shadowops": ROOT+"atlas-tactical-service.json",
                      "bridgesquad": ROOT+"atlas-bridgesquad-service.json",
                      "pawn-action": ROOT+"atlas-pawn-action-service.json"}
HELPERS = {"prepare":"shadowops-identity-atlas-prepare",
           "release_helper":"shadowops-identity-atlas-deploy",
           "preflight":"shadowops-identity-atlas-preflight",
           "backup":"shadowops-identity-atlas-backup",
           "local_reader":"shadowops-identity-staging"}
VAULT = re.compile(r"ocid1\.vault\.[A-Za-z0-9._-]{10,200}\Z")
SHA = re.compile(r"[a-f0-9]{40}\Z")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")


def trusted(path, directory=False):
    for parent in path.parents:
        meta = parent.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
            raise ValueError("Untrusted operator directory")
    meta = path.lstat()
    valid = stat.S_ISDIR(meta.st_mode) if directory else stat.S_ISREG(meta.st_mode)
    if not valid or meta.st_uid != 0 or meta.st_mode & 0o022:
        raise ValueError("Untrusted operator file")


def load_helper(name, path):
    trusted(path)
    prepare_imports()
    loader = SourceFileLoader("radar_"+name, str(path))
    spec = spec_from_loader(loader.name, loader)
    module = module_from_spec(spec)
    loader.exec_module(module)
    return module


def parse(argv, *, predecessors=PREDECESSORS):
    if len(argv) != 7 or argv[0] != "deploy":
        raise ValueError("Explicit release pair required")
    _, vault, predecessor, old_sha, old_digest, new_sha, new_digest = argv
    if (not VAULT.fullmatch(vault) or predecessor not in predecessors
            or not SHA.fullmatch(old_sha) or not SHA.fullmatch(new_sha)
            or not DIGEST.fullmatch(old_digest) or not DIGEST.fullmatch(new_digest)
            or (old_digest == new_digest and old_sha != new_sha)):
        raise ValueError("Invalid release pair")
    return (vault, {"config":predecessors[predecessor],"source_sha":old_sha,"digest":old_digest},
            {"config":RADAR,"source_sha":new_sha,"digest":new_digest})


def parse_project(argv):
    if len(argv) != 8 or argv[0] != "deploy-project" or argv[1] not in PROJECT_CANDIDATES:
        raise ValueError("Explicit reviewed project and release pair required")
    project = argv[1]
    predecessors = PREDECESSORS
    if project in ("bridgesquad", "pawn-action"):
        predecessors = {**PREDECESSORS, "tactical": PROJECT_CANDIDATES["tactical-shadowops"],
                        "cyberradar": RADAR}
    if project == "pawn-action":
        predecessors = {**predecessors, "bridgesquad": PROJECT_CANDIDATES["bridgesquad"]}
    vault, previous, candidate = parse(["deploy", *argv[2:]], predecessors=predecessors)
    if project == "pawn-action" and (previous["digest"] != candidate["digest"] or previous["source_sha"] != candidate["source_sha"]):
        raise ValueError("Pawn Action must reuse the exact active image")
    candidate["config"] = PROJECT_CANDIDATES[project]
    return project, vault, previous, candidate


def prepare_imports():
    trusted(LIB, directory=True)
    # All installed Python modules must be root-owned, regular and non-writable
    # by non-root users before adding the isolated library directory.
    for path in LIB.glob("*.py"):
        trusted(path)
    if str(LIB) not in sys.path:
        sys.path.insert(0, str(LIB))


def installed_update(previous, candidate, **kwargs):
    prepare_imports()
    from radar_atlas_host_operator import update_from_vault
    return update_from_vault(previous, candidate, **kwargs)


def execute(argv, *, uid=os.geteuid, load=load_helper, update=installed_update):
    if uid() != 0:
        raise ValueError("Root operator only")
    vault, previous, candidate = parse(argv)
    helpers = {name:load(name, SBIN / filename) for name, filename in HELPERS.items()}
    return update(previous, candidate, vault=vault, **helpers)


def installed_project_update(project, previous, candidate, **kwargs):
    prepare_imports()
    from radar_atlas_host_operator import update_project_from_vault
    return update_project_from_vault(project, previous, candidate, **kwargs)


def execute_project(argv, *, uid=os.geteuid, load=load_helper, update=installed_project_update):
    if uid() != 0:
        raise ValueError("Root operator only")
    project, vault, previous, candidate = parse_project(argv)
    helpers = {name:load(name, SBIN / filename) for name, filename in HELPERS.items()}
    return update(project, previous, candidate, vault=vault, **helpers)


def installed_reconcile(project, **kwargs):
    prepare_imports()
    from radar_atlas_host_operator import reconcile_project_from_vault
    return reconcile_project_from_vault(project, **kwargs)


def registered_policy(project):
    prepare_imports()
    from identity_staging_host_catalog import trusted_catalog_root
    from project_registered_identity import ConsumerPolicy
    root = trusted_catalog_root()
    return ConsumerPolicy(project, root=root), root


def installed_registered_reconcile(project, *, root, vault, local_reader, **helpers):
    prepare_imports()
    from identity_staging_host_catalog import trusted_catalog_root
    from radar_atlas_host_operator import reconcile_registered

    def current():
        if trusted_catalog_root() != root:
            raise ValueError("Staging catalog checkout changed")
        return local_reader.registered_service_config(vault)

    return reconcile_registered(project, root=root, vault_service=current, **helpers)


def execute_reconcile(argv, *, uid=os.geteuid, load=load_helper, reconcile=installed_reconcile,
                      policy_for=registered_policy, registered=installed_registered_reconcile):
    if uid() != 0:
        raise ValueError("Root operator only")
    if (len(argv) not in (2, 3) or argv[0] not in ("reconcile-project", "verify-project")
            or not re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", argv[1])
            or len(argv[1]) > 45
            or (len(argv) == 3 and not VAULT.fullmatch(argv[2]))):
        raise ValueError("Invalid config-only reconciliation request")
    project = argv[1]
    if project != "pawn-action":
        # Read-only registered verification is safe before the remaining
        # shared readers are migrated. Never admit a new activation or an
        # arbitrary Vault reference through this entrypoint yet.
        if len(argv) != 2 or argv[0] != "verify-project":
            raise ValueError("Registered activation requires reader compatibility")
        policy, root = policy_for(project)
        if policy.project != project:
            raise ValueError("Invalid config-only reconciliation request")
        # Use the same validated fixed root rather than accepting a CLI path.
        helpers = {name: load(name, SBIN / filename) for name, filename in HELPERS.items()}
        vault = helpers["local_reader"].discover_staging_vault()
        if not isinstance(vault, str) or not VAULT.fullmatch(vault):
            raise ValueError("Staging Vault discovery blocked")
        print("IDENTITY_ATLAS_VAULT_REFERENCE discovered", flush=True)
        return registered(project, root=root, vault=vault, verify_only=True, **helpers)
    helpers = {name: load(name, SBIN / filename) for name, filename in HELPERS.items()}
    vault = argv[2] if len(argv) == 3 else helpers["local_reader"].discover_staging_vault()
    if not isinstance(vault, str) or not VAULT.fullmatch(vault):
        raise ValueError("Staging Vault discovery blocked")
    print("IDENTITY_ATLAS_VAULT_REFERENCE " + ("explicit" if len(argv) == 3 else "discovered"), flush=True)
    if argv[0] == "verify-project":
        return reconcile(project, vault=vault, verify_only=True, **helpers)
    return reconcile(project, vault=vault, **helpers)


def installed_portal_reader_verify(*, vault, local_reader, prepare):
    prepare_imports()
    from portal_registered_host_readiness import verify_host_readers
    return verify_host_readers(vault=vault, local_reader=local_reader, prepare=prepare)


def execute_portal_reader_verify(argv, *, uid=os.geteuid, load=load_helper,
                                 verify=installed_portal_reader_verify):
    if uid() != 0:
        raise ValueError("Root operator only")
    if (len(argv) != 2 or argv[0] != "verify-portal-readers"
            or not VAULT.fullmatch(argv[1])
            or not argv[1].startswith("ocid1.vault.oc1.eu-frankfurt-1.")):
        raise ValueError("Invalid explicit staging Vault reference")
    return verify(vault=argv[1], local_reader=load("local_reader", SBIN / HELPERS["local_reader"]),
                  prepare=load("prepare", SBIN / HELPERS["prepare"]))



def portal_custody_reader(*, vault, local_reader, root, proof, verify_code, catalog_root):
    """Fixed portal proof reader; every custody recheck fences installed code."""
    if proof.get("status") != "portal-reader-compatible" or proof.get("custody_present") is not True:
        raise ValueError("Portal custody and compatible readers required")
    expected = {"source_sha": proof["reader_sha"], "files": proof["reader_files"]}

    def current():
        if catalog_root() != root or verify_code(root) != expected:
            raise ValueError("Installed registered readers differ from reviewed checkout")
        config = local_reader.registered_service_config(vault)
        if "universe-portal" not in config.get("consumers", {}):
            raise ValueError("Portal custody and compatible readers required")
        return config

    return current


def installed_portal_operation(operation, *, vault, local_reader, prepare, release_helper,
                               preflight, backup, image_pair=None):
    prepare_imports()
    from identity_staging_host_catalog import trusted_catalog_root
    from identity_staging_registered_reader_policy import verify_installation
    from portal_registered_host_readiness import verify_host_readers
    from radar_atlas_host_operator import reconcile_registered, upgrade_registered_portal_image

    root = trusted_catalog_root()
    proof = verify_host_readers(vault=vault, local_reader=local_reader, prepare=prepare, root=root)
    current = portal_custody_reader(vault=vault, local_reader=local_reader, root=root, proof=proof,
                                    verify_code=verify_installation, catalog_root=trusted_catalog_root)
    helpers = dict(root=root, prepare=prepare, release_helper=release_helper,
                   preflight=preflight, backup=backup, vault_service=current)
    if operation == "reconcile-portal" and image_pair is None:
        return reconcile_registered("universe-portal", **helpers)
    if operation == "upgrade-portal-image" and proof.get("active") is True and image_pair is not None:
        return upgrade_registered_portal_image(*image_pair, **helpers)
    raise ValueError("Invalid portal operation")


def execute_portal_operation(argv, *, uid=os.geteuid, load=load_helper,
                             operate=installed_portal_operation):
    if uid() != 0:
        raise ValueError("Root operator only")
    if (len(argv) not in (2, 6) or not VAULT.fullmatch(argv[1])
            or not argv[1].startswith("ocid1.vault.oc1.eu-frankfurt-1.")):
        raise ValueError("Invalid explicit staging Vault reference")
    operation, vault, *image_pair = argv
    if operation == "reconcile-portal" and not image_pair:
        pair = None
    elif (operation == "upgrade-portal-image" and len(image_pair) == 4
            and SHA.fullmatch(image_pair[0]) and DIGEST.fullmatch(image_pair[1])
            and SHA.fullmatch(image_pair[2]) and DIGEST.fullmatch(image_pair[3])
            and image_pair[0] != image_pair[2] and image_pair[1] != image_pair[3]):
        pair = tuple(image_pair)
    else:
        raise ValueError("Invalid portal operation")
    helpers = {name: load(name, SBIN / filename) for name, filename in HELPERS.items()}
    return operate(operation, vault=vault, image_pair=pair, **helpers)


PORTAL = "universe-portal"
PROJECT_SLUG = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")


def registered_project(argv, command, policy_for):
    """Exact reviewed registered project and explicit Frankfurt staging Vault."""
    if (len(argv) != 3 or argv[0] != command or not PROJECT_SLUG.fullmatch(argv[1])
            or len(argv[1]) > 45 or argv[1] == PORTAL
            or not VAULT.fullmatch(argv[2])
            or not argv[2].startswith("ocid1.vault.oc1.eu-frankfurt-1.")):
        raise ValueError("Invalid registered project request")
    policy, root = policy_for(argv[1])
    # The project name, never its audience: receipts and checkpoints name it.
    if policy.project != argv[1]:
        raise ValueError("Invalid registered project request")
    return argv[1], argv[2], root


def installed_registered_reader_verify(project, *, vault, local_reader, prepare, root):
    prepare_imports()
    from portal_registered_host_readiness import verify_registered_host_readers
    return verify_registered_host_readers(project, vault=vault, local_reader=local_reader,
                                          prepare=prepare, root=root)


def execute_registered_reader_verify(argv, *, uid=os.geteuid, load=load_helper,
                                     policy_for=registered_policy,
                                     verify=installed_registered_reader_verify):
    """Read-only: prove installed readers accept this project's custody."""
    if uid() != 0:
        raise ValueError("Root operator only")
    project, vault, root = registered_project(argv, "verify-registered-readers", policy_for)
    return verify(project, vault=vault, root=root,
                  local_reader=load("local_reader", SBIN / HELPERS["local_reader"]),
                  prepare=load("prepare", SBIN / HELPERS["prepare"]))


def registered_custody_reader(*, project, audience, vault, local_reader, root, proof,
                              verify_code, catalog_root):
    """Fixed project proof reader; every custody recheck fences installed code."""
    if (proof.get("status") != "registered-reader-compatible" or proof.get("project") != project
            or proof.get("custody_present") is not True):
        raise ValueError("Registered custody and compatible readers required")
    expected = {"source_sha": proof["reader_sha"], "files": proof["reader_files"]}

    def current():
        if catalog_root() != root or verify_code(root) != expected:
            raise ValueError("Installed registered readers differ from reviewed checkout")
        config = local_reader.registered_service_config(vault)
        if audience not in config.get("consumers", {}):
            raise ValueError("Registered custody and compatible readers required")
        return config

    return current


def installed_registered_operation(project, *, vault, local_reader, prepare, release_helper,
                                   preflight, backup, image_pair=None, expected_release=None):
    prepare_imports()
    from identity_staging_host_catalog import trusted_catalog_root
    from identity_staging_registered_reader_policy import verify_installation
    from portal_registered_host_readiness import verify_registered_host_readers
    from project_registered_identity import ConsumerPolicy
    from radar_atlas_host_operator import reconcile_registered, upgrade_registered_image

    root = trusted_catalog_root()
    audience = ConsumerPolicy(project, root=root).audience
    proof = verify_registered_host_readers(project, vault=vault, local_reader=local_reader,
                                           prepare=prepare, root=root)
    if expected_release is not None and (proof["identity_source_sha"], proof["identity_digest"]) != expected_release:
        raise ValueError("Expected previous release differs")
    current = registered_custody_reader(
        project=project, audience=audience, vault=vault, local_reader=local_reader, root=root,
        proof=proof, verify_code=verify_installation, catalog_root=trusted_catalog_root)
    helpers = dict(root=root, prepare=prepare, release_helper=release_helper,
                   preflight=preflight, backup=backup, vault_service=current)
    if image_pair is not None:
        if proof.get("active") is not True:
            raise ValueError("Registered active custody required")
        return upgrade_registered_image(project, *image_pair, **helpers)
    if expected_release is not None:
        helpers["expected_release"] = expected_release
    return reconcile_registered(project, **helpers)


def execute_registered_operation(argv, *, uid=os.geteuid, load=load_helper,
                                 policy_for=registered_policy,
                                 operate=installed_registered_operation):
    """Config-only activation of one registered project, behind its custody proof."""
    if uid() != 0:
        raise ValueError("Root operator only")
    if len(argv) == 5 and argv[0] == "reconcile-registered-exact":
        project, vault, _ = registered_project(argv[:3], "reconcile-registered-exact", policy_for)
        if not SHA.fullmatch(argv[3]) or not DIGEST.fullmatch(argv[4]):
            raise ValueError("Exact registered release required")
        extra = {"expected_release": tuple(argv[3:])}
    else:
        project, vault, _ = registered_project(argv, "reconcile-registered", policy_for)
        extra = {}
    helpers = {name: load(name, SBIN / filename) for name, filename in HELPERS.items()}
    return operate(project, vault=vault, **helpers, **extra)


def execute_registered_image_upgrade(argv, *, uid=os.geteuid, load=load_helper,
                                     policy_for=registered_policy,
                                     operate=installed_registered_operation):
    """Root-only exact image pair, same reviewed active registered mount."""
    if uid() != 0:
        raise ValueError("Root operator only")
    if len(argv) != 7:
        raise ValueError("Distinct immutable image pair required")
    project, vault, _ = registered_project(argv[:3], "upgrade-registered-image", policy_for)
    old_sha, old_digest, new_sha, new_digest = argv[3:]
    if (not SHA.fullmatch(old_sha) or not SHA.fullmatch(new_sha)
            or not DIGEST.fullmatch(old_digest) or not DIGEST.fullmatch(new_digest)
            or old_sha == new_sha or old_digest == new_digest):
        raise ValueError("Distinct immutable image pair required")
    helpers = {name: load(name, SBIN / filename) for name, filename in HELPERS.items()}
    return operate(project, vault=vault,
                   image_pair=(old_sha, old_digest, new_sha, new_digest), **helpers)


def installed_registration_invite_activation(source_sha, digest, *, vault, local_reader,
                                            prepare, release_helper, preflight, backup):
    prepare_imports()
    from identity_staging_host_catalog import trusted_catalog_root
    from identity_staging_registered_reader_policy import verify_installation
    from radar_atlas_host_operator import reconcile_registration_invite

    root = trusted_catalog_root()
    expected = verify_installation(root)
    # First activation is only allowed on a signed descendant of the closed
    # registration implementation. Never activate on the old public image.
    result = subprocess.run(
        ["/usr/bin/git", "-C", str(root), "merge-base", "--is-ancestor",
         "9f7074dbb2893aa2428b517be090754ed24742f4", source_sha],
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root",
             "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
        capture_output=True, timeout=20)
    if result.returncode:
        raise ValueError("Unreviewed staging invitation image")

    def current():
        if trusted_catalog_root() != root or verify_installation(root) != expected:
            raise ValueError("Installed registered readers differ from reviewed checkout")
        return local_reader.registered_service_config(vault)

    return reconcile_registration_invite(source_sha, digest, root=root, prepare=prepare,
        release_helper=release_helper, preflight=preflight, backup=backup, vault_service=current)


def execute_registration_invite_activation(argv, *, uid=os.geteuid, load=load_helper,
                                           operate=installed_registration_invite_activation):
    if (uid() != 0 or len(argv) != 4 or argv[0] != "activate-registration-invite"
            or not VAULT.fullmatch(argv[1]) or not argv[1].startswith("ocid1.vault.oc1.eu-frankfurt-1.")
            or not SHA.fullmatch(argv[2]) or not DIGEST.fullmatch(argv[3])):
        raise ValueError("Invalid explicit staging invitation activation")
    _, vault, source_sha, digest = argv
    helpers = {name: load(name, SBIN / filename) for name, filename in HELPERS.items()}
    return operate(source_sha, digest, vault=vault, **helpers)


def installed_image_upgrade(*args, **helpers):
    prepare_imports()
    from radar_atlas_host_operator import upgrade_active_image
    return upgrade_active_image(*args, **helpers)


def execute_image_upgrade(argv, *, uid=os.geteuid, load=load_helper, upgrade=installed_image_upgrade):
    if uid() != 0:
        raise ValueError("Root operator only")
    if len(argv) not in (5, 6) or argv[0] != "upgrade-image":
        raise ValueError("Distinct immutable image pair required")
    _, old_sha, old_digest, new_sha, new_digest, *reference = argv
    if reference and (not VAULT.fullmatch(reference[0])
                      or not reference[0].startswith("ocid1.vault.oc1.eu-frankfurt-1.")):
        raise ValueError("Invalid explicit staging Vault reference")
    if (not SHA.fullmatch(old_sha) or not SHA.fullmatch(new_sha)
            or not DIGEST.fullmatch(old_digest) or not DIGEST.fullmatch(new_digest)
            or old_sha == new_sha or old_digest == new_digest):
        raise ValueError("Distinct immutable image pair required")
    helpers = {name: load(name, SBIN / filename) for name, filename in HELPERS.items()}
    if reference:
        # Same explicit root-only Vault reference as the existing project
        # operator. Never fall back silently if discovery or custody fails.
        return upgrade(old_sha, old_digest, new_sha, new_digest, vault=reference[0], **helpers)
    return upgrade(old_sha, old_digest, new_sha, new_digest, **helpers)


# Exact, fixed messages only. Never print raw exception text, traceback,
# provider output, secrets, file contents or unreviewed exception types.
BLOCK_REASONS = {
    "Root operator only": "root-required",
    "Portal custody and compatible readers required": "portal-custody-or-readers-unverified",
    "Registered custody and compatible readers required": "registered-custody-or-readers-unverified",
    "Registered active custody required": "registered-active-custody-unverified",
    "Invalid explicit staging invitation activation": "invitation-activation-invalid",
    "Unreviewed staging invitation image": "invitation-image-unreviewed",
    "Staging invitation custody missing": "invitation-custody-missing",
    "Existing invitation configuration differs": "invitation-config-differs",
    "Invalid registered project request": "invalid-registered-project-request",
    "Invalid portal operation": "invalid-portal-operation",
    "Distinct image and unchanged registered config required": "invalid-release-pair",
    "Installed registered readers differ from reviewed checkout": "reader-compatibility-unverified",
    "Registered reader observation changed": "reader-observation-changed",
    "Distinct immutable image pair required": "invalid-release-pair",
    "Invalid explicit staging Vault reference": "vault-discovery-blocked",
    "Distinct image and unchanged active config required": "invalid-release-pair",
    "Active consumer custody differs": "consumer-custody",
    "Legacy Atlas custody required": "consumer-custody",
    "Active config changed": "config-changed",
    "Registered activation requires reader compatibility": "reader-compatibility-unverified",
    "No eligible registered staging application": "invalid-project-or-release-pair",
    "Explicit pending staging registration required": "invalid-project-or-release-pair",
    "Invalid config-only reconciliation request": "invalid-reconcile-request",
    "Staging Vault discovery blocked": "vault-discovery-blocked",
    "Consumer custody differs": "consumer-custody",
    "Consumer not active": "consumer-not-active",
    "Explicit release pair required": "invalid-release-pair",
    "Explicit reviewed project and release pair required": "invalid-project-or-release-pair",
    "Invalid release pair": "invalid-release-pair",
    "Pawn Action must reuse the exact active image": "image-change-not-allowed",
    "Untrusted operator directory": "operator-custody",
    "Untrusted operator file": "operator-custody",
    "Untrusted lock directory": "lock-custody",
    "Atlas lock directory must be private": "lock-custody",
    "Untrusted Atlas deploy lock": "lock-custody",
    "Pending Atlas transition": "pending-transition",
    "Pending transition requires reconciliation": "pending-transition",
    "Expected previous release differs": "active-release-changed",
    "Identity is not healthy": "identity-unhealthy",
    "Untrusted private config metadata": "config-custody",
    "Private config changed during read": "config-changed",
    "Current project custody unavailable": "vault-custody",
    "Current Radar custody unavailable": "vault-custody",
    "Vault is not an exact single-consumer extension": "consumer-custody",
    "Non-database custody changed": "consumer-custody",
    "Independent canonical consumer proof required": "consumer-custody",
    "Invalid independent consumer credentials": "consumer-custody",
    "Candidate custody differs": "candidate-config-conflict",
    "Recent authenticated Atlas backup required": "backup-invalid-or-expired",
    "Recent matching Atlas restore evidence required": "restore-evidence-invalid",
    "Active lifecycle backup custody differs": "restore-evidence-invalid",
    "Recent authenticated lifecycle schema 3 backup required": "restore-evidence-invalid",
    "Recent matching lifecycle schema 3 restore evidence required": "restore-evidence-invalid",
    "Unsafe restore receipt": "restore-receipt-custody",
    "Restore rehearsal receipt missing": "restore-rehearsal-failed",
    "Restore refresh not verified": "restore-rehearsal-unverified",
    "Recent matching restore evidence required": "restore-evidence-invalid",
    "Restore evidence no longer valid": "restore-evidence-changed",
    "Signed Identity image verification failed": "image-attestation-failed",
    "Signed Identity image admission blocked": "image-attestation-failed",
    "Image provenance not admitted": "image-attestation-failed",
    "Fixed Compose operation failed": "compose-operation-failed",
    "Fixed Compose operation unavailable": "compose-operation-unavailable",
    "Connectivity preflight not proven": "connectivity-preflight-failed",
    "Existing release not proven": "active-release-unverified",
    "Release custody changed": "release-custody-changed",
    "Vault custody changed before transition": "vault-custody-changed",
    "Unexpected public Identity response": "public-identity-response",
    "Public Identity release unverifiable": "public-release-unverified",
    "Atlas rollback unverified; checkpoint retained": "rollback-unverified-stop",
    "Candidate failed; previous release verified": "candidate-failed-rollback-verified",
}


def blocked_reason(exc):
    if isinstance(exc, BlockingIOError):
        return "lock-busy"
    try:
        return BLOCK_REASONS.get(str(exc), "unclassified-stop")
    except Exception:
        return "unclassified-stop"


def main():
    try:
        if sys.argv[1:2] == ["verify-portal-readers"]:
            result = execute_portal_reader_verify(sys.argv[1:])
            if result.get("status") != "portal-reader-compatible" or result.get("activation_performed") is not False:
                raise ValueError("Unknown reconciliation result")
            print("PORTAL_REGISTERED_READERS_LOCAL_VERIFIED reader_sha=" + result["reader_sha"]
                  + " files=" + str(result["reader_files"]) + " source_sha=" + result["identity_source_sha"]
                  + " digest=" + result["identity_digest"] + " custody="
                  + ("present" if result["custody_present"] else "absent") + " active="
                  + ("true" if result["active"] else "false"))
            return 0
        if sys.argv[1:2] in (["reconcile-portal"], ["upgrade-portal-image"]):
            result = execute_portal_operation(sys.argv[1:])
            if sys.argv[1] == "reconcile-portal":
                if result.get("status") not in ("activated", "already-configured-callbacks-verified"):
                    raise ValueError("Unknown reconciliation result")
                marker = "PORTAL_REGISTERED_RECONCILE_OK status=" + result["status"]
            else:
                marker = "PORTAL_REGISTERED_IMAGE_UPGRADE_OK"
            print(marker + " source_sha=" + result["source_sha"] + " digest=" + result["digest"])
            return 0
        if sys.argv[1:2] == ["verify-registered-readers"]:
            result = execute_registered_reader_verify(sys.argv[1:])
            if (result.get("status") != "registered-reader-compatible"
                    or result.get("project") != sys.argv[2]
                    or result.get("activation_performed") is not False):
                raise ValueError("Unknown reconciliation result")
            print("REGISTERED_READERS_LOCAL_VERIFIED project=" + result["project"]
                  + " reader_sha=" + result["reader_sha"]
                  + " files=" + str(result["reader_files"]) + " source_sha=" + result["identity_source_sha"]
                  + " digest=" + result["identity_digest"] + " custody="
                  + ("present" if result["custody_present"] else "absent") + " active="
                  + ("true" if result["active"] else "false"))
            return 0
        if sys.argv[1:2] in (["reconcile-registered"], ["reconcile-registered-exact"]):
            result = execute_registered_operation(sys.argv[1:])
            if result.get("status") not in ("activated", "already-configured-callbacks-verified"):
                raise ValueError("Unknown reconciliation result")
            print("REGISTERED_RECONCILE_OK project=" + sys.argv[2] + " status=" + result["status"]
                  + " source_sha=" + result["source_sha"] + " digest=" + result["digest"])
            return 0
        if sys.argv[1:2] == ["upgrade-registered-image"]:
            result = execute_registered_image_upgrade(sys.argv[1:])
            print("REGISTERED_IMAGE_UPGRADE_OK project=" + sys.argv[2]
                  + " source_sha=" + result["source_sha"] + " digest=" + result["digest"])
            return 0
        if sys.argv[1:2] == ["activate-registration-invite"]:
            result = execute_registration_invite_activation(sys.argv[1:])
            if result.get("status") not in ("activated", "already-configured-callbacks-verified"):
                raise ValueError("Unknown reconciliation result")
            print("STAGING_INVITATION_ACTIVATED status=" + result["status"]
                  + " source_sha=" + result["source_sha"] + " digest=" + result["digest"])
            return 0
        if sys.argv[1:2] in (["reconcile-project"], ["verify-project"]):
            result = execute_reconcile(sys.argv[1:])
            allowed = (("already-configured-callbacks-verified",) if sys.argv[1] == "verify-project"
                       else ("activated", "already-configured-callbacks-verified"))
            if result["status"] not in allowed:
                raise ValueError("Unknown reconciliation result")
            print("IDENTITY_ATLAS_PROJECT_RECONCILE_OK status=" + result["status"]
                  + " source_sha=" + result["source_sha"] + " digest=" + result["digest"])
            return 0
        if sys.argv[1:2] == ["upgrade-image"]:
            result = execute_image_upgrade(sys.argv[1:])
            marker = "IDENTITY_ATLAS_IMAGE_UPGRADE_OK"
        elif sys.argv[1:2] == ["deploy-project"]:
            result = execute_project(sys.argv[1:])
            marker = "IDENTITY_ATLAS_PROJECT_DEPLOY_OK"
        else:
            result = execute(sys.argv[1:])
            marker = "IDENTITY_ATLAS_RADAR_DEPLOY_OK"
        print(marker+" source_sha="+result["source_sha"]+" digest="+result["digest"])
        return 0
    except Exception as exc:
        print("IDENTITY_ATLAS_RADAR_BLOCKED reason=" + blocked_reason(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
