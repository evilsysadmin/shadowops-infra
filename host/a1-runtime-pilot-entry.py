#!/usr/bin/python3 -I
"""Fixed, non-root synthetic pilot entry. No caller-supplied arguments."""
import fcntl
import hashlib
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import time

ACCOUNT = "shadowops-runtime"
HOME = Path("/var/lib/shadowops-a1-runtime")
LIB = Path("/usr/local/lib/shadowops/a1-runtime-pilot")
FILES = {
    "a1_runtime_podman_pilot.py": "e8f19d1ccb56894c484c4d1508367fa298a3d6f99d7703f22d2e264c5080165c",
    "a1_runtime_rootless_pilot.py": "f6511ed197111e67194e9bb45700c1381c3e2424bef1f0687451151f26c27563",
    "a1_runtime_container_lab.py": "f2a27c57cc3a59d95a7ab2db599560d6ad5f16f457ddcdbd5523b284336a6b08",
    "a1_runtime_reconcile.py": "ba9762109e7e9c8738ab17dddf696fb865d0eee96a0cfda84e2c1fd4884911bf",
    "a1_runtime_rehearsal.py": "4b1050966f2aeceef050d61e9d8e37d45b85b0aa6b108c7323e2116f7b22e275",
}
PUBLIC_FILES = {
    "a-manifest.json": "057b41c52d2f5c13b7dba32626a728357e0d2d1ba70590d28b5ff98214554a6d",
    "a-bundle.json": "85cdf0e6cdcd31771b277843b20bbf5aca97ec5bc2b40a53622493851c432c8c",
    "b-manifest.json": "7dc2f5032770614f8dd790ed2d3376e79f06fbf44937d456b3ee768ccf51ae8e",
    "b-bundle.json": "f1031b8dc4f16452fc367dac3dd05980c093bf8ce56ae527d3c753fd2e41e5d5",
}
PREFIX = "A1_PODMAN_PILOT_BLOCKED reason="
ACK = "A1_PODMAN_PILOT_OK signed_images=2 rollback=verified fixture_checkpoint=preserved resource_limits=verified cleanup=verified existing_services=not-modified staging_admission=false"
ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(HOME), "LANG": "C.UTF-8"}

def trusted(path, directory=False):
    for entry in (path, *path.parents):
        st = entry.lstat()
        if st.st_uid or st.st_mode & 0o022 or stat.S_ISLNK(st.st_mode):
            raise ValueError("unsafe installed path")
        if entry != path or directory:
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError("not a directory")
        elif not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("not a regular file")

def validate_library(lib):
    trusted(lib, directory=True)
    if {p.name for p in lib.iterdir()} != set(FILES) | {"attestation"}:
        raise ValueError("unexpected installed file")
    for name, digest in FILES.items():
        p = lib / name
        trusted(p)
        if hashlib.sha256(p.read_bytes()).hexdigest() != digest:
            raise ValueError("installed bytes changed")
    evidence = lib / "attestation"
    trusted(evidence, directory=True)
    if {p.name for p in evidence.iterdir()} != set(PUBLIC_FILES):
        raise ValueError("unexpected installed evidence")
    for name, digest in PUBLIC_FILES.items():
        p = evidence / name
        trusted(p)
        if hashlib.sha256(p.read_bytes()).hexdigest() != digest:
            raise ValueError("installed evidence changed")


def verify_account():
    user = pwd.getpwnam(ACCOUNT)
    st = HOME.lstat()
    if (os.geteuid() == 0 or os.getuid() != user.pw_uid or os.geteuid() != user.pw_uid
            or os.getgid() != user.pw_gid or os.getegid() != user.pw_gid
            or not set(os.getgroups()) <= {user.pw_gid} or Path(user.pw_dir) != HOME
            or user.pw_shell != "/usr/sbin/nologin" or st.st_uid != user.pw_uid
            or not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o077):
        raise ValueError("dedicated account unverified")

def main():
    if len(sys.argv) != 1:
        return 2
    try:
        verify_account()
        validate_library(LIB)
        # One invocation at a time; no arbitrary commands, arguments or env.
        # A previous invocation leaves a cooldown, even if its test failed.
        fd = os.open(HOME / "pilot.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "r+") as lock:
            st = os.fstat(lock.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077 or st.st_nlink != 1:
                raise ValueError("lock unverified")
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            previous = lock.read(64).strip()
            now = int(time.time())
            if previous and (not previous.isdecimal() or now - int(previous) < 600):
                raise ValueError("pilot cooldown")
            lock.seek(0)
            lock.truncate()
            lock.write(str(now))
            lock.flush()
            os.fsync(lock.fileno())
            result = subprocess.run(
                ["/usr/bin/python3", "-I", "-B", str(LIB / "a1_runtime_podman_pilot.py")],
                cwd=HOME, env=ENV, capture_output=True, text=True, timeout=310,
            )
            if result.returncode == 0 and result.stdout.splitlines() == [ACK]:
                print(ACK)
                return 0
            # Only the finite existing pilot failure classification is public.
            sys.path.insert(0, str(LIB))
            from a1_runtime_podman_pilot import REASONS
            lines = result.stdout.splitlines()
            reason = lines[0][len(PREFIX):] if len(lines) == 1 and lines[0].startswith(PREFIX) else ""
            print(PREFIX + (reason if reason in REASONS else "fixed-command-blocked"))
            return 1
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print(PREFIX + "fixed-command-blocked")
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
