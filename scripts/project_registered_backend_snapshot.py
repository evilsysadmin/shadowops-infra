"""Read reviewed staging backend declarations as data, never executable code.

The future root operator uses installed parsers, not code from the fetched
revision. No checkout, arbitrary caller path/remote, Vault, or Docker action.
"""
from __future__ import annotations

from contextlib import contextmanager
import os
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile

import project_registered_backend as backend

REMOTE = "https://github.com/evilsysadmin/shadowops-infra.git"
MAIN_REF = "refs/shadowops/backend-main"
SHA = re.compile(r"[a-f0-9]{40}\Z")
DATA_PATH = re.compile(r"config/(?:identity/platform-contract|(?:projects|registered-backends)/[a-z][a-z0-9-]{1,39})\.json\Z")
MAX_BLOB = 65536
MAX_FILES = 64
GIT_ENV = {
    "PATH": "/usr/bin:/bin", "HOME": "/root",
    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "https",
}


class SnapshotBlocked(ValueError):
    """Fixed diagnostic only."""


def require(condition, reason):
    if not condition:
        raise SnapshotBlocked(reason)


def invoke(repository, *args):
    try:
        result = subprocess.run(
            ["/usr/bin/git", "--no-optional-locks", "-C", str(repository),
             "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
             "-c", "credential.helper=", "-c", "http.followRedirects=false",
             "-c", "http.sslVerify=true", "-c", "protocol.allow=never",
             "-c", "protocol.https.allow=always", *args],
            env=GIT_ENV, capture_output=True, timeout=120)
        require(result.returncode == 0, "trusted-main-unavailable")
        return result.stdout
    except (OSError, subprocess.TimeoutExpired):
        raise SnapshotBlocked("trusted-main-unavailable") from None


def extract(git, exact_sha, destination):
    """Extract only normal JSON blobs at a previously admitted exact commit."""
    require(isinstance(exact_sha, str) and SHA.fullmatch(exact_sha), "invalid-infra-revision")
    require(git("rev-parse", "--verify", MAIN_REF + "^{commit}").strip() == exact_sha.encode(),
            "infra-revision-changed")
    listed = git("ls-tree", "-r", "-z", exact_sha, "--", "config/projects",
                 "config/registered-backends", "config/identity/platform-contract.json")
    require(len(listed) <= 32768 and listed.endswith(b"\0"), "invalid-data-inventory")
    rows = listed[:-1].split(b"\0")
    require(1 <= len(rows) <= MAX_FILES, "invalid-data-inventory")
    seen = set()
    for row in rows:
        try:
            meta, name = row.decode("ascii").split("\t")
            mode, kind, oid = meta.split(" ")
        except (ValueError, UnicodeError):
            raise SnapshotBlocked("invalid-data-inventory") from None
        require(mode == "100644" and kind == "blob" and SHA.fullmatch(oid)
                and DATA_PATH.fullmatch(name) and name not in seen, "unreviewed-data-entry")
        seen.add(name)
        try:
            size = int(git("cat-file", "-s", oid).strip())
        except ValueError:
            raise SnapshotBlocked("invalid-data-size") from None
        require(0 < size <= MAX_BLOB, "invalid-data-size")
        raw = git("cat-file", "blob", oid)
        require(len(raw) == size, "invalid-data-size")
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(raw)
    require("config/identity/platform-contract.json" in seen
            and any(p.startswith("config/projects/") for p in seen)
            and any(p.startswith("config/registered-backends/") for p in seen),
            "incomplete-data-inventory")


def match_installed_policy(git, exact_sha, hashes):
    """Treat reviewed source blobs as bytes only; refuse changed root policy."""
    require(isinstance(hashes, dict) and 1 <= len(hashes) <= 32, "invalid-installed-policy")
    for path, digest in hashes.items():
        require(isinstance(path, str) and re.fullmatch(r"(?:(?:host/registered-backend-staging|host/a1-registered-release-control|scripts/[a-z_]+|scripts/shared_a1_host_guard|scripts/a1_(?:component_consumer|component_manifest|component_package|release_gate|registered_auth_evidence|registered_budget|registered_release_adapter|registered_release_data|registered_operator|registered_backup(?:_bundle|_host|_operation|_remote|_restore)?))\.py|host/a1-registered-runtime-requirements\.txt)", path)
                and isinstance(digest, str) and re.fullmatch(r"[a-f0-9]{64}", digest), "invalid-installed-policy")
        record = git("ls-tree", exact_sha, "--", path)
        match = re.fullmatch(rb"100644 blob ([a-f0-9]{40})\t" + re.escape(path.encode()) + rb"\n", record)
        require(match is not None, "installed-policy-source-changed")
        oid=match.group(1).decode()
        size=git("cat-file", "-s", oid).strip()
        require(size.isdigit() and 0 < int(size) <= 1024*1024, "installed-policy-source-changed")
        raw = git("cat-file", "blob", oid)
        require(len(raw)==int(size) and hashlib.sha256(raw).hexdigest() == digest, "installed-policy-source-changed")


@contextmanager
def snapshot(project, exact_sha, *, git_call=invoke, installed_hashes=None):
    """Run installed parser against a private, bounded snapshot of fixed main.

    Temporary Git objects and JSON files are the only writes. The caller must
    re-admit the current main under the deployment lock before any mutation.
    """
    require(isinstance(project, str) and backend.SLUG.fullmatch(project)
            and isinstance(exact_sha, str) and SHA.fullmatch(exact_sha), "invalid-request")
    with tempfile.TemporaryDirectory(prefix="shadowops-backend-data-") as directory:
        root = Path(directory)
        repo, data = root / "objects", root / "data"
        repo.mkdir(mode=0o700)
        data.mkdir(mode=0o700)
        def git(*args):
            return git_call(repo, *args)
        git("init", "--bare", "--template=")
        git("fetch", "--depth=1", "--no-tags", "--no-recurse-submodules",
            "--no-write-fetch-head", REMOTE, "refs/heads/main:" + MAIN_REF)
        extract(git, exact_sha, data)
        if installed_hashes is not None:
            match_installed_policy(git, exact_sha, installed_hashes)
        try:
            backend.target(project, data)
        except Exception:
            raise SnapshotBlocked("unreviewed-backend-data") from None
        yield data
