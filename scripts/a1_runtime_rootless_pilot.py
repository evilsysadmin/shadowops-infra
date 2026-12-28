#!/usr/bin/env python3
"""One temporary, non-root, signed synthetic A1 fixture pair.

No root installer, persistent user service, existing daemon/socket, host bind
mounts, game data, provider credential, configurable image or caller command.
A disposable user systemd unit is an enforced resource boundary, not just
a Docker CLI request. Missing delegation is a blocked pilot, not a fallback.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import a1_runtime_container_lab as ci

SOURCE = "84e12e60ce29d1410a85a747f1aa490aae6263a0"
IMAGE = "ghcr.io/evilsysadmin/shadowops-a1-runtime-fixture"
DIGESTS = {
    "a": "sha256:057b41c52d2f5c13b7dba32626a728357e0d2d1ba70590d28b5ff98214554a6d",
    "b": "sha256:7dc2f5032770614f8dd790ed2d3376e79f06fbf44937d456b3ee768ccf51ae8e",
}
SIGNER = "evilsysadmin/shadowops-infra/.github/workflows/a1-runtime-container-lab.yml"
MAX_MEMORY = 1024 * 1024**2
MAX_TASKS = 128
UNIT_RE = re.compile(r"shadowops-a1-rootless-[a-f0-9]{20}\.service\Z")
ROOT_RE = re.compile(r"shadowops-a1-rootless-[a-zA-Z0-9_]+\Z")
ACK = "A1_ROOTLESS_PILOT_OK signed_images=2 rollback=verified fixture_checkpoint=preserved resource_limits=verified cleanup=verified existing_services=not-modified staging_admission=false"
INNER_ACK = "A1_ROOTLESS_INNER_OK"
BLOCK_REASONS = frozenset({
    "required-tool-missing", "required-tool-unsafe", "private-root-unverified",
    "invalid-unit", "cgroup-v2-unverified", "cgroup-unit-mismatch", "cgroup-limits-unverified",
    "signed-image-unverified", "private-rootless-socket-unverified", "ambiguous-rootless-inspection",
    "rootless-docker-operation-blocked", "invalid-fixture-variant", "signed-image-label-mismatch",
    "not-arm64", "rootless-daemon-start-blocked", "rootless-daemon-isolation-unverified",
    "nonroot-arm64-required", "user-manager-unavailable", "host-capacity-insufficient",
    "cleanup-unverified", "isolated-pilot-blocked", "invalid-entrypoint", "unclassified",
})
def child_failure(stdout):
    marker = "A1_ROOTLESS_PILOT_BLOCKED reason="
    reasons = [line[len(marker):] for line in stdout.splitlines() if line.startswith(marker)]
    return reasons[0] if len(reasons) == 1 and reasons[0] in BLOCK_REASONS else "isolated-pilot-blocked"

class Blocked(RuntimeError):
    pass

def require(condition, reason):
    if not condition:
        raise Blocked(reason)

def run_cmd(args, env, timeout=30):
    return subprocess.run(args, env=env, capture_output=True, text=True, timeout=timeout)

def trusted_executable(name):
    candidate = shutil.which(name, path="/usr/local/bin:/usr/bin:/bin")
    require(candidate is not None, "required-tool-missing")
    resolved = Path(candidate).resolve(strict=True)
    require(resolved.is_file() and os.access(resolved, os.X_OK), "required-tool-unsafe")
    for path in (resolved, *resolved.parents):
        info = path.stat()
        require(info.st_uid == 0 and not info.st_mode & 0o022, "required-tool-unsafe")
    return str(resolved)

def private_directory(path, uid):
    info = path.lstat()
    return stat.S_ISDIR(info.st_mode) and info.st_uid == uid and not info.st_mode & 0o077

def own_socket(path, uid):
    try:
        info = path.lstat()
        return stat.S_ISSOCK(info.st_mode) and info.st_uid == uid
    except OSError:
        return False

def checked_root(root):
    require(os.geteuid() != 0 and root.parent == Path("/tmp") and ROOT_RE.fullmatch(root.name)
            and private_directory(root, os.geteuid()), "private-root-unverified")
    return root

def clean_env(root):
    return {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(root), "LANG": "C.UTF-8",
            "XDG_RUNTIME_DIR": str(root / "run"), "DOCKER_CONFIG": str(root / "docker-config"),
            "GH_CONFIG_DIR": str(root / "gh-config"), "GH_PROMPT_DISABLED": "1",
            "GH_NO_UPDATE_NOTIFIER": "1", "TMPDIR": str(root), "DOCKERD_ROOTLESS_ROOTLESSKIT_NET": "slirp4netns",
            "DOCKERD_ROOTLESS_ROOTLESSKIT_PORT_DRIVER": "none",
            "DOCKERD_ROOTLESS_ROOTLESSKIT_FLAGS": "--disable-host-loopback"}

def limits(cgroup_text, unit, root=Path("/sys/fs/cgroup")):
    require(UNIT_RE.fullmatch(unit), "invalid-unit")
    lines = cgroup_text.splitlines()
    require(len(lines) == 1 and lines[0].startswith("0::/"), "cgroup-v2-unverified")
    relative = Path(lines[0][4:])
    require(relative.name == unit and ".." not in relative.parts and not relative.is_absolute(), "cgroup-unit-mismatch")
    path = root / relative
    try:
        mem = int((path / "memory.max").read_text().strip())
        tasks = int((path / "pids.max").read_text().strip())
        quota, period = map(int, (path / "cpu.max").read_text().split())
    except (OSError, ValueError):
        raise Blocked("cgroup-limits-unverified") from None
    require(0 < mem <= MAX_MEMORY and 0 < tasks <= MAX_TASKS and
            0 < quota * 2 <= period, "cgroup-limits-unverified")
    return path

def verify_attestation(variant, env):
    digest = DIGESTS[variant]
    result = run_cmd([trusted_executable("gh"), "attestation", "verify", "oci://" + IMAGE + "@" + digest,
                      "--bundle-from-oci", "--repo", "evilsysadmin/shadowops-infra",
                      "--signer-workflow", SIGNER, "--source-ref", "refs/heads/main",
                      "--source-digest", SOURCE, "--predicate-type", "https://slsa.dev/provenance/v1",
                      "--format", "json"], env, 45)
    require(result.returncode == 0 and len(result.stdout) <= 2*1024**2, "signed-image-unverified")
    try:
        records = json.loads(result.stdout)
        for record in records:
            verification = record["verificationResult"]
            cert = verification["signature"]["certificate"]
            statement = verification["statement"]
            if cert.get("sourceRepositoryIdentifier") != "1421049151" or cert.get("sourceRepositoryOwnerIdentifier") != "12677236":
                continue
            if statement.get("predicateType") != "https://slsa.dev/provenance/v1":
                continue
            if any(subject.get("name") == IMAGE and subject.get("digest", {}).get("sha256") == digest[7:]
                   for subject in statement["subject"]):
                return
    except (ValueError, KeyError, TypeError, AttributeError):
        pass
    raise Blocked("signed-image-unverified")

class RootlessLab(ci.Lab):
    def __init__(self, root, env):
        self.root, self.env = checked_root(root), env
        self.socket = root / "run" / "docker.sock"
        self.key = secrets.token_hex(10)
        self.container = "shadowops-a1-lab-" + self.key
        self.volume = self.container + "-data"
        self.images, self.owned_volume = {}, False

    def docker(self, *args, allow_missing=False, timeout=30):
        require(private_directory(self.root / "run", os.geteuid()) and own_socket(self.socket, os.geteuid()),
                "private-rootless-socket-unverified")
        result = run_cmd([trusted_executable("docker"), "--host", "unix://" + str(self.socket), *args],
                         self.env, timeout)
        if allow_missing and result.returncode != 0:
            require("no such" in result.stderr.lower() or "not found" in result.stderr.lower(),
                    "ambiguous-rootless-inspection")
            return None
        require(result.returncode == 0 and len(result.stdout) <= 4096, "rootless-docker-operation-blocked")
        return result.stdout.strip()

    def build(self, variant):
        require(variant in DIGESTS and variant not in self.images, "invalid-fixture-variant")
        digest = DIGESTS[variant]
        ref = IMAGE + "@" + digest
        verify_attestation(variant, self.env)
        self.docker("pull", "--platform=linux/arm64", ref, timeout=75)
        actual = self.docker("image", "inspect", "--format",
            '{{.Id}}|{{.Os}}/{{.Architecture}}|{{.Config.User}}|{{index .Config.Labels "org.opencontainers.image.revision"}}|{{index .Config.Labels "io.shadowops.runtime-fixture.variant"}}|{{index .Config.Labels "io.shadowops.runtime-fixture"}}|{{join .RepoDigests ","}}', ref)
        iid, *labels, repo_digests = actual.split("|")
        require(ci.IID.fullmatch(iid) and ref in repo_digests.split(",") and labels == ["linux/arm64", "65532:65532", SOURCE, variant, "true"],
                "signed-image-label-mismatch")
        self.images[variant] = iid
        return iid

    def cleanup(self):
        try:
            super().cleanup()
        finally:
            # Remove exact candidates only, in the verified disposable daemon.
            for iid in tuple(self.images.values()):
                self.docker("image", "rm", iid)

def inner(root, unit):
    checked_root(root)
    require(os.uname().machine in ("aarch64", "arm64"), "not-arm64")
    cgroup = limits(Path("/proc/self/cgroup").read_text(), unit)
    (root / "cgroup").write_text(str(cgroup))
    for name in ("run", "docker-config", "gh-config", "data", "exec"):
        (root / name).mkdir(mode=0o700)
    env = clean_env(root)
    tempfile.tempdir = str(root)
    for name in ("rootlesskit", "slirp4netns", "newuidmap", "newgidmap", "dockerd-rootless.sh", "gh", "docker"):
        trusted_executable(name)
    lab = RootlessLab(root, env)
    # Private daemon only. No bridge or published port; the only containers
    # later started use network=none. No user bus or ambient Docker env in child.
    with open(os.devnull, "wb") as log:
        daemon = subprocess.Popen([trusted_executable("dockerd-rootless.sh"),
            "--host=unix://" + str(lab.socket), "--data-root=" + str(root / "data"),
            "--exec-root=" + str(root / "exec"), "--pidfile=" + str(root / "daemon.pid"),
            "--storage-driver=vfs", "--iptables=false", "--ip6tables=false", "--bridge=none",
            "--exec-opt=native.cgroupdriver=cgroupfs"], env=env, stdout=log, stderr=log)
        try:
            for _ in range(40):
                require(daemon.poll() is None, "rootless-daemon-start-blocked")
                if own_socket(lab.socket, os.geteuid()):
                    try:
                        info = lab.docker("info", "--format", "{{json .SecurityOptions}}|{{.DockerRootDir}}|{{.CgroupVersion}}|{{.CgroupDriver}}", timeout=5)
                        options, data, version, driver = info.split("|")
                        require("name=rootless" in json.loads(options) and data == str(root / "data")
                                and version == "2" and driver == "cgroupfs", "rootless-daemon-isolation-unverified")
                        break
                    except (Blocked, ValueError, subprocess.SubprocessError):
                        pass
                time.sleep(.5)
            else:
                raise Blocked("rootless-daemon-start-blocked")
            ci.run(lab)
            limits(Path("/proc/self/cgroup").read_text(), unit)
        finally:
            # The outer transient unit also kills all its processes on stop.
            if daemon.poll() is None:
                daemon.terminate()
                try: daemon.wait(timeout=10)
                except subprocess.TimeoutExpired: daemon.kill(); daemon.wait(timeout=5)
    print(INNER_ACK)

def outer():
    require(os.geteuid() != 0 and os.uname().machine in ("aarch64", "arm64"), "nonroot-arm64-required")
    uid = os.geteuid()
    user_runtime = Path("/run/user") / str(uid)
    try:
        ready = private_directory(user_runtime, uid) and own_socket(user_runtime / "bus", uid)
    except OSError:
        ready = False
    require(ready, "user-manager-unavailable")
    mem = int(next(row.split()[1] for row in Path("/proc/meminfo").read_text().splitlines() if row.startswith("MemAvailable:")))
    require(mem >= 3072*1024 and shutil.disk_usage("/tmp").free >= 4*1024**3, "host-capacity-insufficient")
    for name in ("systemd-run", "systemctl", "rootlesskit", "slirp4netns", "newuidmap", "newgidmap", "dockerd-rootless.sh", "gh", "docker"):
        trusted_executable(name)
    root = Path(tempfile.mkdtemp(prefix="shadowops-a1-rootless-", dir="/tmp"))
    unit = "shadowops-a1-rootless-" + secrets.token_hex(10) + ".service"
    env = clean_env(root)
    manager_env = dict(env, XDG_RUNTIME_DIR=str(user_runtime), DBUS_SESSION_BUS_ADDRESS="unix:path="+str(user_runtime / "bus"))
    verified_cleanup = False
    try:
        cmd = [trusted_executable("systemd-run"), "--user", "--wait", "--collect", "--pipe", "--quiet",
               "--unit="+unit, "--property=MemoryMax=1G", "--property=CPUQuota=50%",
               "--property=TasksMax=128", "--property=RuntimeMaxSec=240s", "--property=TimeoutStopSec=15s",
               "--property=KillMode=control-group", "--property=Delegate=yes",
               "/usr/bin/env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8",
               "/usr/bin/python3", "-I", "-B", str(Path(__file__).resolve()), "--inner", str(root), unit]
        try:
            result = run_cmd(cmd, manager_env, 265)
        finally:
            # Stop only our cryptographically random unit; never the host engine.
            run_cmd([trusted_executable("systemctl"), "--user", "stop", unit], manager_env, 20)
            show = run_cmd([trusted_executable("systemctl"), "--user", "show", unit,
                            "--property=ActiveState", "--value"], manager_env, 10)
            verified_cleanup = show.stdout.strip() in ("inactive", "failed") and "Failed to connect" not in show.stderr
            if (root / "cgroup").is_file():
                cgroup = Path((root / "cgroup").read_text().strip())
                require(cgroup.is_relative_to("/sys/fs/cgroup") and cgroup.name == unit, "cleanup-unverified")
                if cgroup.exists():
                    verified_cleanup = verified_cleanup and "populated 0" in (cgroup / "cgroup.events").read_text().splitlines()
            require(verified_cleanup, "cleanup-unverified")
        require(result.returncode == 0 and INNER_ACK in result.stdout.splitlines(), child_failure(result.stdout))
    finally:
        if verified_cleanup:
            try:
                shutil.rmtree(root)
            except OSError:
                raise Blocked("cleanup-unverified") from None
    require(not root.exists(), "cleanup-unverified")
    print(ACK)

def main():
    try:
        if len(sys.argv) == 1:
            outer()
        elif len(sys.argv) == 4 and sys.argv[1] == "--inner":
            inner(Path(sys.argv[2]), sys.argv[3])
        else:
            raise Blocked("invalid-entrypoint")
        return 0
    except Blocked as exc:
        # Fixed reasons only; never raw provider, daemon, socket or user output.
        reason = str(exc)
        if reason not in BLOCK_REASONS:
            reason = "unclassified"
        print("A1_ROOTLESS_PILOT_BLOCKED reason="+reason)
    except (OSError, ValueError, subprocess.SubprocessError, RuntimeError):
        print("A1_ROOTLESS_PILOT_BLOCKED reason=unclassified")
    return 1

if __name__ == "__main__":
    raise SystemExit(main())
