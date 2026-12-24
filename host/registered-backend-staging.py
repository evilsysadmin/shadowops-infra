#!/usr/bin/python3 -I
"""Fixed read-only root entrypoint for registered staging backends.

No deployment, Vault read, arbitrary command/URL/path or production operation.
The first-release transaction remains uncallable through this entrypoint.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

sys.dont_write_bytecode = True
LIB = Path("/usr/local/lib/shadowops/registered-backend")
WRAPPER = Path("/usr/local/sbin/shadowops-registered-backend")
LOCK = Path("/var/lib/shadowops/registered-backend.lock")
SHA = re.compile(r"[a-f0-9]{40}\Z")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
PROJECT = re.compile(r"[a-z][a-z0-9-]{1,39}\Z")
MODULES = frozenset({
    "project_registered_backend.py", "project_registered_backend_snapshot.py",
    "project_registered_backend_host_plan.py", "project_registered_backend_host_admission.py",
    "project_onboarding.py", "project_staging_protection.py", "project_pages_inventory.py",
    "project_pages_provision.py", "project_release_admission.py", "github_evidence_retry.py",
    "shared_a1_host_guard.py",
})


class Blocked(ValueError):
    """Fixed diagnostic only."""


def require(condition, reason):
    if not condition:
        raise Blocked(reason)


def parse(args):
    require(len(args) == 5 and args[0] == "inspect" and PROJECT.fullmatch(args[1])
            and SHA.fullmatch(args[2]) and SHA.fullmatch(args[3]) and DIGEST.fullmatch(args[4]),
            "invalid-request")
    return tuple(args[1:])


def trusted(path, mode=None, *, directory=False):
    for parent in path.parents:
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                "untrusted-installed-policy")
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(kind(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
            and (directory or info.st_nlink == 1)
            and (mode is None or stat.S_IMODE(info.st_mode) == mode), "untrusted-installed-policy")


def verify_policy(library=LIB, wrapper=WRAPPER, *, check=trusted):
    check(library, 0o755, directory=True)
    check(wrapper, 0o755)
    require({path.name for path in library.iterdir()} == MODULES | {"manifest.json"}, "unexpected-installed-policy-files")
    manifest = library / "manifest.json"
    check(manifest, 0o644)
    raw = manifest.read_bytes()
    require(len(raw) <= 8192, "untrusted-installed-policy")
    data = json.loads(raw)
    require(isinstance(data, dict) and set(data) == {"source_sha", "files", "wrapper_sha256"}
            and isinstance(data["source_sha"], str) and SHA.fullmatch(data["source_sha"])
            and isinstance(data["files"], dict) and set(data["files"]) == MODULES,
            "untrusted-installed-policy")
    require(hashlib.sha256(wrapper.read_bytes()).hexdigest() == data["wrapper_sha256"], "installed-wrapper-mismatch")
    for name in MODULES:
        path = library / name
        check(path, 0o644)
        require(hashlib.sha256(path.read_bytes()).hexdigest() == data["files"][name], "installed-reader-mismatch")
    return data["source_sha"]


@contextmanager
def locked():
    trusted(LOCK.parent, directory=True)
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600, "untrusted-host-lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def observe(request, reader_sha, *, snapshot, target, admit, plan):
    project, infra_sha, source_sha, digest = request
    with snapshot(project, infra_sha) as data:
        spec = target(project, data)
        admit(spec, infra_sha, source_sha, digest)
        result = plan(project, data)
        admit(spec, infra_sha, source_sha, digest)
        return {**result, "reader_sha": reader_sha, "infra_sha": infra_sha, "source_sha": source_sha,
                "digest": digest, "image_attested": True, "vault_verified": False,
                "identity_verified": False, "tunnel_ownership_verified": False,
                "deployment_authorized": False}


def execute(args):
    request = parse(args)
    require(os.geteuid() == 0, "root-required")
    with locked():
        reader_sha = verify_policy()
        sys.path.insert(0, str(LIB))
        from project_registered_backend_snapshot import snapshot
        from project_registered_backend import target
        from project_registered_backend_host_admission import admit
        from project_registered_backend_host_plan import plan_first
        output = observe(request, reader_sha, snapshot=snapshot, target=target, admit=admit, plan=plan_first)
        require(verify_policy() == reader_sha, "installed-reader-changed")
        return output


def main():
    try:
        print("REGISTERED_BACKEND_HOST_PLAN " + json.dumps(execute(sys.argv[1:]), sort_keys=True))
        return 0
    except BlockingIOError:
        print("REGISTERED_BACKEND_HOST_PLAN_BLOCKED reason=lock-busy", file=sys.stderr)
    except Blocked as exc:
        # All values in this exception are fixed local diagnostics.
        print("REGISTERED_BACKEND_HOST_PLAN_BLOCKED reason=" + str(exc), file=sys.stderr)
    except Exception:
        print("REGISTERED_BACKEND_HOST_PLAN_BLOCKED reason=unverified-host-state", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
