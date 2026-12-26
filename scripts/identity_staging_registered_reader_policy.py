"""Fixed installed registered reader inventory and root-only comparison.

Only reviewed installed code is compared with the trusted checkout. No
provider, Vault, Docker or config-content access.
"""
from pathlib import Path
import os
import re
import stat
import subprocess

REGISTERED_MODULES = (
    "identity_staging_bundle", "identity_staging_backup", "identity_staging_atlas_backup",
    "identity_staging_atlas_admission", "identity_staging_atlas_restore", "identity_staging_atlas_backup_v3",
    "identity_staging_invite_activation",
    "identity_staging_host_catalog", "identity_staging_registered_reader_policy", "identity_staging_atlas_consumer_config",
    "project_registered_identity", "project_registered_identity_transition", "portal_registered_host_readiness",
    "radar_atlas_host_operator", "radar_atlas_private_config", "radar_atlas_host_observation",
    "radar_identity_image_admission", "identity_staging_atlas_pawn_action_release",
    "project_onboarding", "project_staging_protection", "project_pages_inventory",
    "project_pages_provision", "project_release_admission", "github_evidence_retry",
)
REGISTERED_WRAPPERS = (
    ("host/identity-staging-deploy.py", "/usr/local/sbin/shadowops-identity-staging", "755"),
    ("host/identity-staging-backup.py", "/usr/local/sbin/shadowops-identity-staging-backup", "755"),
    ("host/identity-atlas-staging-backup.py", "/usr/local/sbin/shadowops-identity-atlas-backup", "755"),
    ("host/identity-atlas-staging-prepare.py", "/usr/local/sbin/shadowops-identity-atlas-prepare", "755"),
    ("host/identity-atlas-staging-preflight.py", "/usr/local/sbin/shadowops-identity-atlas-preflight", "755"),
    ("host/identity-atlas-staging-deploy.py", "/usr/local/sbin/shadowops-identity-atlas-deploy", "755"),
)
CATALOG = ("football-of-matthias.json", "pawn-action.json", "shadowops-black-protocol.json",
           "tactical-shadowops.json", "tactics-of-matthias.json")
REGISTERED_SOURCES = REGISTERED_WRAPPERS + tuple(
    ("scripts/" + name + ".py", "/usr/local/lib/shadowops/" + name + ".py", "644")
    for name in REGISTERED_MODULES) + (
    ("config/identity/platform-contract.json",
     "/opt/shadowops-infra/config/identity/platform-contract.json", "644"),
) + tuple(("config/projects/" + name, "/opt/shadowops-infra/config/projects/" + name, "644")
          for name in CATALOG)

ROOT_ONLY_SOURCES = (
    ("host/identity-atlas-staging-cyberradar.py", "/usr/local/sbin/shadowops-identity-atlas-project", "700"),
    ("host/identity-atlas-staging-cyberradar.py", "/usr/local/sbin/shadowops-identity-atlas-cyberradar", "700"),
)
MAX_BYTES = 1024 * 1024


class ReaderCompatibilityBlocked(ValueError):
    pass


def read_installed(path, mode, *, uid=0):
    path = Path(path)
    try:
        for directory in path.parents:
            meta = directory.lstat()
            if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != uid or meta.st_mode & 0o022:
                raise ReaderCompatibilityBlocked("Untrusted installed reader directory")
        before = path.lstat()
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != uid
                or stat.S_IMODE(before.st_mode) != int(mode, 8)
                or not 0 < before.st_size <= MAX_BYTES):
            raise ReaderCompatibilityBlocked("Untrusted installed reader file")
        data = path.read_bytes()
        after = path.lstat()
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_mode)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_mode)
                or len(data) != before.st_size):
            raise ReaderCompatibilityBlocked("Installed reader changed during proof")
        return data
    except OSError:
        raise ReaderCompatibilityBlocked("Installed reader unavailable") from None


def compare_readers(read_source, read_target, *, sources=REGISTERED_SOURCES + ROOT_ONLY_SOURCES):
    for source, target, mode in sources:
        expected = read_source(source)
        observed = read_target(target, mode)
        if not isinstance(expected, bytes) or not 0 < len(expected) <= MAX_BYTES or observed != expected:
            raise ReaderCompatibilityBlocked("Installed registered readers differ from reviewed checkout")
    return len(sources)


def verify_installation(root):
    # Only the existing trusted root checkout and committed bytes can supply
    # expected data. Neither caller paths nor the active Vault are inputs.
    from identity_staging_host_catalog import trusted_catalog_root
    if os.geteuid() != 0 or trusted_catalog_root() != root:
        raise ReaderCompatibilityBlocked("Trusted root catalog required")
    def git(*args):
        return subprocess.run(
            ["/usr/bin/git", "--no-optional-locks", "-C", str(root),
             "-c", "core.fsmonitor=false", *args],
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root",
                 "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
            capture_output=True, check=True, timeout=10).stdout

    try:
        head = git("rev-parse", "--verify", "HEAD").strip().decode("ascii")
        if not re.fullmatch(r"[a-f0-9]{40}",head):
            raise ReaderCompatibilityBlocked("Untrusted reader source revision")
        if git("status", "--porcelain", "--untracked-files=no"):
            raise ReaderCompatibilityBlocked("Modified reader checkout")
        count = compare_readers(lambda source: git("show", head + ":" + source), read_installed)
        if git("rev-parse", "--verify", "HEAD").strip().decode("ascii") != head:
            raise ReaderCompatibilityBlocked("Reader checkout changed")
        return {"source_sha": head, "files": count}
    except (OSError, UnicodeError, subprocess.SubprocessError):
        raise ReaderCompatibilityBlocked("Registered reader code proof unavailable") from None
