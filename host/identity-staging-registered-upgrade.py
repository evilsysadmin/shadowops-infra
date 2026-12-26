#!/opt/shadowops/oci-venv/bin/python -I
"""Delegated staging image upgrade and explicitly reviewed consumer operation.
Never install code, create custody, accept a caller path/Vault, execute arbitrary
commands or deploy production. The Tactics-only consumer pilot is separately
fenced by exact current Infra and the live lifecycle-v3 Identity release."""
import fcntl
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from contextlib import contextmanager

sys.dont_write_bytecode = True
ROOT = Path("/opt/shadowops-infra")
LIB = Path("/usr/local/lib/shadowops")
STATE = Path("/var/lib/shadowops/identity-staging")
OPERATOR = "/usr/local/sbin/shadowops-identity-atlas-project"
WRAPPER = "/usr/local/sbin/shadowops-identity-registered-upgrade"
SOURCE = "host/identity-staging-registered-upgrade.py"
REMOTE = "https://github.com/evilsysadmin/shadowops-infra.git"
MAIN_REF = "refs/shadowops/identity-upgrade-main"
PROJECT = "shadowops-black-protocol"
CONSUMER_PROJECT = "tactics-of-matthias"
SHA = re.compile(r"[a-f0-9]{40}\Z")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
VAULT = re.compile(r"ocid1\.vault\.oc1\.eu-frankfurt-1\.[A-Za-z0-9._-]{10,180}\Z")
ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME": "/root",
       "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
       "GIT_TERMINAL_PROMPT": "0", "GH_PROMPT_DISABLED": "1"}

class Blocked(ValueError):
    """Fixed diagnostic only."""

def parse(args):
    if (len(args) != 5 or args[0] != "upgrade" or not SHA.fullmatch(args[1])
            or not DIGEST.fullmatch(args[2]) or not SHA.fullmatch(args[3])
            or not DIGEST.fullmatch(args[4]) or args[1] == args[3] or args[2] == args[4]):
        raise Blocked("invalid-release-pair")
    return tuple(args[1:])

def trusted(path, directory=False):
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise Blocked("untrusted-host-policy")
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise Blocked("untrusted-host-policy")

def git(*args):
    result = subprocess.run(
        ["/usr/bin/git", "--no-optional-locks", "-C", str(ROOT),
         "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
         "-c", "credential.helper=", "-c", "http.followRedirects=false",
         "-c", "http.sslVerify=true", "-c", "protocol.allow=never",
         "-c", "protocol.https.allow=always", *args],
        env=ENV, capture_output=True, timeout=120)
    if result.returncode:
        raise Blocked("source-or-reader-compatibility-blocked")
    return result.stdout

def admit_pair(pair, reader_sha, sources, *, run_git=git):
    old_sha, _, new_sha, _ = pair
    if not SHA.fullmatch(reader_sha):
        raise Blocked("untrusted-host-policy")
    # Only download immutable objects from the fixed protected main ref.
    # No checkout, reset, executable installation, pull, remote selection, or
    # force update of the local tracking ref. HEAD stays on the reviewed policy.
    run_git("fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head",
            REMOTE, "refs/heads/main:" + MAIN_REF)
    main = run_git("rev-parse", "--verify", MAIN_REF + "^{commit}").strip().decode("ascii")
    if not SHA.fullmatch(main):
        raise Blocked("untrusted-main")
    run_git("merge-base", "--is-ancestor", old_sha, new_sha)
    run_git("merge-base", "--is-ancestor", new_sha, main)
    # A candidate with unchanged compatibility inputs relative to the exact
    # running predecessor does not require newer root readers. If these
    # inputs changed, require the already-installed reviewed reader revision
    # to match the candidate. Never fetch/execute replacement root policy.
    try:
        run_git("diff", "--quiet", old_sha, new_sha, "--", *sources)
    except Blocked:
        run_git("diff", "--quiet", reader_sha, new_sha, "--", *sources)
    if run_git("rev-parse", "--verify", "HEAD").strip().decode("ascii") != reader_sha:
        raise Blocked("reader-checkout-changed")

@contextmanager
def upgrade_lock():
    trusted(STATE, directory=True)
    fd = os.open(STATE / "registered-image-upgrade.lock",
                 os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
            raise Blocked("untrusted-host-policy")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)

def installed_policy():
    trusted(ROOT, directory=True)
    trusted(LIB, directory=True)
    for path in LIB.glob("*.py"):
        trusted(path)
    sys.path.insert(0, str(LIB))
    from identity_staging_host_catalog import trusted_catalog_root
    from identity_staging_registered_reader_policy import (
        verify_installation, read_installed, REGISTERED_SOURCES, ROOT_ONLY_SOURCES)
    if trusted_catalog_root() != ROOT:
        raise Blocked("untrusted-host-policy")
    proof = verify_installation(ROOT)
    if read_installed(WRAPPER, "755") != git("show", proof["source_sha"] + ":" + SOURCE):
        raise Blocked("untrusted-host-policy")
    vault = read_installed(str(STATE / "backup-vault"), "600").decode("ascii").strip()
    if not VAULT.fullmatch(vault):
        raise Blocked("vault-custody")
    sources = tuple(sorted({source for source, _, _ in REGISTERED_SOURCES + ROOT_ONLY_SOURCES}
                           | {"compose.identity.atlas.staging.yaml", "scripts/shared_a1_host_guard.py"}))
    return proof, vault, sources

def active_mount_project(pair, *, root=ROOT, observe=None):
    """Select only the reviewed owner of the actual live staging mount.

    Installed reader/catalog proof has already been checked by execute().
    No caller-controlled project or path is accepted. The fixed root operator
    independently rechecks active custody, exact release and mount under lock.
    """
    from identity_staging_registered_reader_policy import CATALOG
    from project_registered_identity import PORTAL_AUDIENCE, RegisteredIdentityBlocked
    from project_registered_identity_transition import ReleasePolicy, INVITE_CONFIG, LIFECYCLE_ENABLED_CONFIG
    from radar_atlas_host_observation import HostObservation
    anchor = ReleasePolicy(PROJECT, root=root)
    current = (observe or (lambda policy: HostObservation(registered_policy=policy).observe()))(anchor)
    if (not isinstance(current, dict) or set(current) != {"config", "source_sha", "digest"}
            or (current["source_sha"], current["digest"]) != pair[:2]):
        raise Blocked("active-release-changed")
    mount = current["config"]
    # Preserve the two previously admitted common active mounts; never admit
    # the incomplete lifecycle writer or legacy mount through this route.
    if mount in (INVITE_CONFIG, LIFECYCLE_ENABLED_CONFIG):
        return PROJECT
    matches = []
    # Only descriptors in the installed reader byte-proof inventory may own
    # a delegated image upgrade. Portal is the existing explicit registration.
    for project in sorted({name.removesuffix(".json") for name in CATALOG} | {PORTAL_AUDIENCE}):
        try:
            policy = ReleasePolicy(project, root=root)
        except RegisteredIdentityBlocked:
            continue
        if mount == policy.candidate_config:
            matches.append(project)
    if len(matches) != 1:
        raise Blocked("active-mount-unverified")
    return matches[0]


def release(pair, vault, *, runner=subprocess.run, select=active_mount_project):
    old_sha, old_digest, new_sha, new_digest = pair
    if not VAULT.fullmatch(vault):
        raise Blocked("vault-custody")
    project = select(pair)
    # Fixed root operator retains all original gates and rollback; never
    # print arbitrary remote output or the private local custody locator.
    result = runner([OPERATOR, "upgrade-registered-image", project, vault,
                     old_sha, old_digest, new_sha, new_digest],
                    env=ENV, capture_output=True, text=True)
    expected = "REGISTERED_IMAGE_UPGRADE_OK project=" + project + " source_sha=" + new_sha + " digest=" + new_digest
    if result.returncode == 0 and result.stdout.splitlines().count(expected) == 1 and not result.stderr.strip():
        return "REGISTERED_AUTO_UPGRADE_OK old_sha=" + old_sha + " source_sha=" + new_sha + " digest=" + new_digest
    allowed = {"candidate-failed-rollback-verified", "rollback-unverified-stop",
               "active-release-changed", "lock-busy", "image-attestation-failed",
               "reader-compatibility-unverified", "restore-evidence-invalid",
               "pending-transition", "identity-unhealthy", "vault-custody"}
    for line in result.stderr.splitlines():
        prefix = "IDENTITY_ATLAS_RADAR_BLOCKED reason="
        if line.startswith(prefix) and line[len(prefix):] in allowed:
            raise Blocked(line[len(prefix):])
    raise Blocked("upgrade-receipt-unverified")

def execute(args, *, uid=os.geteuid, lock=upgrade_lock, policy=installed_policy,
            admit=admit_pair, upgrade=release):
    pair = parse(args)
    if uid() != 0:
        raise Blocked("root-operator-required")
    with lock():
        proof, vault, sources = policy()
        admit(pair, proof["source_sha"], sources)
        if policy() != (proof, vault, sources):
            raise Blocked("reader-checkout-changed")
        return upgrade(pair, vault)

def parse_consumer(args):
    if (len(args) != 5 or args[0] not in ("inspect-consumer", "activate-consumer")
            or args[1] != CONSUMER_PROJECT or not SHA.fullmatch(args[2])
            or not SHA.fullmatch(args[3]) or not DIGEST.fullmatch(args[4])):
        raise Blocked("invalid-consumer-request")
    return tuple(args)


def admit_consumer(infra, reader_sha, sources, *, run_git=git):
    """Current protected main, installed ancestor and identical reader inputs."""
    if not SHA.fullmatch(infra) or not SHA.fullmatch(reader_sha):
        raise Blocked("untrusted-main")
    run_git("fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head",
            REMOTE, "refs/heads/main:" + MAIN_REF)
    if (run_git("rev-parse", "--verify", MAIN_REF + "^{commit}").strip().decode("ascii") != infra
            or run_git("rev-parse", "--verify", "HEAD").strip().decode("ascii") != reader_sha):
        raise Blocked("reader-or-main-changed")
    run_git("merge-base", "--is-ancestor", reader_sha, infra)
    dependencies = tuple(sorted(set(sources) | {SOURCE, "host/identity-staging.sudoers",
        "host/identity-atlas-staging-backup-v3.service", "host/identity-atlas-staging-backup-v3.timer",
        "scripts/radar_atlas_connectivity.py", "scripts/identity_staging_atlas_activation.py",
        "scripts/identity_staging_atlas_release_pair.py", "scripts/identity_staging_atlas_transition.py",
        "scripts/radar_atlas_release_pair.py", "scripts/radar_atlas_activation.py"}))
    run_git("diff", "--quiet", reader_sha, infra, "--", *dependencies)


def consumer_probe(project, vault, proof, source, digest, *, runner=subprocess.run):
    if project != CONSUMER_PROJECT or not VAULT.fullmatch(vault):
        raise Blocked("invalid-consumer-request")
    result = runner([OPERATOR, "verify-registered-readers", project, vault],
                    env=ENV, capture_output=True, text=True, timeout=180)
    prefix = ("REGISTERED_READERS_LOCAL_VERIFIED project=" + project
              + " reader_sha=" + proof["source_sha"] + " files=" + str(proof["files"])
              + " source_sha=" + source + " digest=" + digest)
    for present in (False, True):
        for active in (False, True):
            if active and not present:
                continue
            expected = prefix + " custody=" + ("present" if present else "absent") + " active=" + str(active).lower()
            if (result.returncode == 0 and result.stdout.splitlines() == [expected]
                    and not result.stderr.strip()):
                return present, active
    raise Blocked("consumer-reader-receipt-unverified")


def consumer_activate(project, vault, source, digest, *, runner=subprocess.run):
    if project != CONSUMER_PROJECT or not VAULT.fullmatch(vault):
        raise Blocked("invalid-consumer-request")
    result = runner([OPERATOR, "reconcile-registered-exact", project, vault, source, digest],
                    env=ENV, capture_output=True, text=True, timeout=1200)
    for status in ("activated", "already-configured-callbacks-verified"):
        expected = ("REGISTERED_RECONCILE_OK project=" + project + " status=" + status
                    + " source_sha=" + source + " digest=" + digest)
        if result.returncode == 0 and result.stdout.splitlines() == [expected] and not result.stderr.strip():
            return status
    allowed = {"candidate-failed-rollback-verified", "rollback-unverified-stop", "lock-busy",
               "active-release-changed", "pending-transition", "restore-evidence-invalid", "identity-unhealthy"}
    prefix = "IDENTITY_ATLAS_RADAR_BLOCKED reason="
    for line in result.stderr.splitlines():
        if line.startswith(prefix) and line[len(prefix):] in allowed:
            raise Blocked(line[len(prefix):])
    raise Blocked("consumer-activation-unverified-inspect")


def execute_consumer(args, *, uid=os.geteuid, lock=upgrade_lock, policy=installed_policy,
                     admit=admit_consumer, probe=consumer_probe, activate=consumer_activate):
    mode, project, infra, source, digest = parse_consumer(args)
    if uid() != 0:
        raise Blocked("root-operator-required")
    with lock():
        proof, vault, sources = policy()
        def fence():
            admit(infra, proof["source_sha"], sources)
            if policy() != (proof, vault, sources):
                raise Blocked("reader-checkout-changed")
        fence()
        present, active = probe(project, vault, proof, source, digest)
        fence()
        if mode == "activate-consumer":
            if not present:
                raise Blocked("consumer-custody-absent")
            # One config-only transaction. Exact source/digest is checked
            # under the common Atlas lock by the root operator itself.
            activate(project, vault, source, digest)
            present, active = probe(project, vault, proof, source, digest)
            if not present or not active:
                raise Blocked("consumer-activation-unverified-inspect")
            fence()
        return ("REGISTERED_CONSUMER_HOST_OK mode=" + mode + " project=" + project
                + " infra_sha=" + infra + " reader_sha=" + proof["source_sha"]
                + " files=" + str(proof["files"]) + " source_sha=" + source + " digest=" + digest
                + " custody=" + ("present" if present else "absent") + " active=" + str(active).lower())


def main():
    args = sys.argv[1:]
    consumer = args[:1] in (["inspect-consumer"], ["activate-consumer"])
    marker = "REGISTERED_CONSUMER_HOST_BLOCKED" if consumer else "REGISTERED_AUTO_UPGRADE_BLOCKED"
    try:
        print(execute_consumer(args) if consumer else execute(args))
        return 0
    except BlockingIOError:
        print(marker + " reason=lock-busy", file=sys.stderr)
    except Blocked as exc:
        print(marker + " reason=" + str(exc), file=sys.stderr)
    except Exception:
        print(marker + " reason=unverified-host-state", file=sys.stderr)
    return 1

if __name__ == "__main__":
    raise SystemExit(main())
