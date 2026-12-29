#!/usr/bin/python3 -I
"""Fixed root entrypoint for registered staging backends.

Inspect and the explicitly reviewed per-project first transaction are
argument-bound root capabilities. No update, arbitrary commands, caller
URLs/paths or production operation.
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
FIRST_PROJECTS = frozenset({"tactics-of-matthias", "tactical-shadowops"})
MODULES = frozenset({
    "project_registered_backend.py", "project_registered_backend_snapshot.py",
    "project_registered_backend_host_plan.py", "project_registered_backend_host_admission.py",
    "project_registered_backend_host_custody.py", "project_registered_backend_first.py",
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
    require(len(args) == 5 and args[0] in ("inspect", "first") and PROJECT.fullmatch(args[1])
            and SHA.fullmatch(args[2]) and SHA.fullmatch(args[3]) and DIGEST.fullmatch(args[4])
            and (args[0] != "first" or args[1] in FIRST_PROJECTS),
            "invalid-request")
    return tuple(args)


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


def observe(request, reader_sha, *, snapshot, target, admit, plan, existing=None):
    project, infra_sha, source_sha, digest = request
    with snapshot(project, infra_sha) as data:
        spec = target(project, data)
        admit(spec, infra_sha, source_sha, digest)
        try:
            result = plan(project, data)
        except Exception as exc:
            from project_registered_backend_snapshot import SnapshotBlocked
            if (not isinstance(exc,SnapshotBlocked) or str(exc)!="existing-backend-requires-update-admission"
                    or existing is None):
                raise
            # Existing and first are mutually exclusive. Failure to establish
            # the exact current projection is still a blocked admission.
            try:
                result = existing(project, source_sha, digest, data)
            except Exception:
                raise SnapshotBlocked("existing-backend-requires-update-admission") from None
        admit(spec, infra_sha, source_sha, digest)
        return {**result, "reader_sha": reader_sha, "infra_sha": infra_sha, "source_sha": source_sha,
                "digest": digest, "image_attested": True, "vault_verified": False,
                "identity_verified": False, "tunnel_ownership_verified": False,
                "deployment_authorized": False}


def perform_first(request, reader_sha, *, snapshot, target, admit, plan, bundle_reader, pull, release, policy):
    """First-only transaction behind the explicitly reviewed root capability."""
    project, infra_sha, source_sha, digest = request
    with snapshot(project, infra_sha) as data:
        spec = target(project, data)
        def fence(spec, infra_sha, source_sha, digest):
            require(policy() == reader_sha, "installed-reader-changed")
            return admit(spec, infra_sha, source_sha, digest)
        # Read the one bundle only after signed image and capacity preflight.
        fence(spec, infra_sha, source_sha, digest)
        plan(project, data)
        bundle = bundle_reader(project, data)
        return release(project, infra_sha, source_sha, digest, data, bundle, admit=fence,
                       pull=lambda api, tunnel: pull(spec, source_sha, digest, api, tunnel))


def execute(args):
    action, *request = parse(args)
    require(os.geteuid() == 0, "root-required")
    with locked():
        reader_sha = verify_policy()
        sys.path.insert(0, str(LIB))
        from project_registered_backend_snapshot import snapshot
        from project_registered_backend import target
        # A reviewed root capability must match every source byte in the
        # exact fetched Infra main. New declarations alone cannot change it.
        hashes = {"scripts/"+name:hashlib.sha256((LIB/name).read_bytes()).hexdigest() for name in MODULES}
        hashes["host/registered-backend-staging.py"] = hashlib.sha256(WRAPPER.read_bytes()).hexdigest()
        def admitted_snapshot(project, infra):
            require(verify_policy() == reader_sha, "installed-reader-changed")
            return snapshot(project,infra,installed_hashes=hashes)
        from project_registered_backend_host_admission import admit
        from project_registered_backend_host_plan import plan_first, observe_existing
        if action == "inspect":
            output = observe(tuple(request), reader_sha, snapshot=admitted_snapshot, target=target, admit=admit, plan=plan_first, existing=observe_existing)
        else:
            from project_registered_backend_host_custody import read_bound_bundle, pull_exact
            from project_registered_backend_first import first_release
            output = perform_first(tuple(request), reader_sha, snapshot=admitted_snapshot, target=target, admit=admit,
                                   plan=plan_first, bundle_reader=read_bound_bundle, pull=pull_exact,
                                   release=first_release, policy=verify_policy)
        require(verify_policy() == reader_sha, "installed-reader-changed")
        return output


def main():
    marker = "REGISTERED_BACKEND_FIRST_RECEIPT" if len(sys.argv) > 1 and sys.argv[1] == "first" else "REGISTERED_BACKEND_HOST_PLAN"
    try:
        print(marker + " " + json.dumps(execute(sys.argv[1:]), sort_keys=True))
        return 0
    except BlockingIOError:
        print(marker + "_BLOCKED reason=lock-busy", file=sys.stderr)
    except Blocked as exc:
        # All values in this exception are fixed local diagnostics.
        print(marker + "_BLOCKED reason=" + str(exc), file=sys.stderr)
    except Exception as exc:
        # Explicit finite reasons only; never output a provider or secret error.
        allowed = {"first-release-rollback-unverified-stop", "first-release-blocked-rollback-verified",
                   "runtime-bundle-unverified", "vault-locator-unverified", "image-pull-unverified",
                   "runtime-identity-binding-unverified", "installed-policy-source-changed",
                   "infra-revision-changed", "source-revision-changed", "image-attestation-unverified",
                   "existing-backend-requires-update-admission", "host-memory-insufficient", "host-disk-insufficient",
                   "backend-port-reserved", "backend-network-already-exists"}
        reason = str(exc) if str(exc) in allowed else "unverified-host-state"
        print(marker + "_BLOCKED reason=" + reason, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
