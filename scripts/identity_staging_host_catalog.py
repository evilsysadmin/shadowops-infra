"""Read the trusted A1 checkout catalog; no provider access or host mutation."""
import os
from pathlib import Path
import re
import stat
import subprocess

from identity_staging_bundle import LEGACY_CONSUMERS, validate

ROOT = Path("/opt/shadowops-infra")
REGISTRY = "config/identity/platform-contract.json"
DESCRIPTOR = re.compile(r"config/projects/[a-z][a-z0-9]*(?:-[a-z0-9]+)*\.json\Z")


class CatalogBlocked(ValueError):
    pass


def _trusted(path, uid, *, directory=False):
    meta = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(meta.st_mode) or meta.st_uid != uid or meta.st_mode & 0o022:
        raise CatalogBlocked("Untrusted staging catalog")
    if not directory and not 0 < meta.st_size <= 65536:
        raise CatalogBlocked("Invalid staging catalog size")


def trusted_catalog_root(*, root=ROOT, expected_uid=0):
    """Accept only regular root-owned metadata exactly matching committed HEAD.

    The explicit SSH installer already pins the checkout to the reviewed SHA.
    This reader does not fetch, switch branches, or accept a path from CLI/env.
    """
    def git(*args):
        return subprocess.run(
            ["/usr/bin/git", "--no-optional-locks", "-C", str(root),
             "-c", "core.fsmonitor=false", *args],
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root",
                 "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
            capture_output=True, check=True, timeout=10).stdout

    try:
        for directory in (root.parent, root, root / ".git", root / "config",
                          root / "config/projects", root / "config/identity"):
            _trusted(directory, expected_uid, directory=True)
        head = git("rev-parse", "--verify", "HEAD").strip()
        if not re.fullmatch(rb"[a-f0-9]{40}", head):
            raise CatalogBlocked("Invalid staging catalog checkout")
        revision = head.decode("ascii")
        names = {path.relative_to(root).as_posix()
                 for path in (root / "config/projects").glob("*.json")}
        if not 0 < len(names) <= 100 or any(not DESCRIPTOR.fullmatch(name) for name in names):
            raise CatalogBlocked("Invalid staging catalog inventory")
        names.add(REGISTRY)
        tracked = git("ls-tree", "-r", "--name-only", revision, "--",
                      "config/projects", REGISTRY).decode("ascii").splitlines()
        if set(tracked) != names or len(tracked) != len(names):
            raise CatalogBlocked("Uncommitted staging catalog")
        for name in sorted(names):
            path = root / name
            _trusted(path, expected_uid)
            if path.read_bytes() != git("show", revision + ":" + name):
                raise CatalogBlocked("Changed staging catalog")
        if git("rev-parse", "--verify", "HEAD").strip() != head:
            raise CatalogBlocked("Staging catalog checkout changed")
        return root
    except (OSError, UnicodeError, subprocess.SubprocessError):
        raise CatalogBlocked("Staging catalog unavailable") from None


def validate_reader_bundle(bundle):
    """Backup/read-only compatibility, without authorizing runtime activation."""
    consumers = bundle.get("consumers") if isinstance(bundle, dict) else None
    root = (trusted_catalog_root() if isinstance(consumers, dict)
            and set(consumers) - LEGACY_CONSUMERS else None)
    validate(bundle, registered_root=root)
