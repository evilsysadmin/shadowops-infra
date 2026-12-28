#!/usr/bin/env python3
"""Real rootless Podman signed-pair synthetic rehearsal, no host deployments.

Only the dedicated account's private storage and user manager are used. The
root-owned user slice is the aggregate bound even if libpod moves container
scopes out of the transient client service. Each container is also checked
against its actual cgroup v2 limits. No Podman/Docker socket or host mounts.
"""
from __future__ import annotations

import json
import hashlib
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import secrets

sys.path.insert(0, str(Path(__file__).resolve().parent))
import a1_runtime_container_lab as ci
import a1_runtime_rootless_pilot as common

ACCOUNT = "shadowops-runtime"
HOME = Path("/var/lib/shadowops-a1-runtime")
INNER_ACK = "A1_PODMAN_INNER_OK"
PODMAN_ACK = "A1_PODMAN_PILOT_OK signed_images=2 rollback=verified fixture_checkpoint=preserved resource_limits=verified cleanup=verified existing_services=not-modified staging_admission=false"
PREFIX = "A1_PODMAN_PILOT_BLOCKED reason="
REASONS = common.BLOCK_REASONS | frozenset({
    "dedicated-account-unverified", "dedicated-slice-unverified",
    "podman-isolation-unverified", "podman-operation-blocked",
    "podman-resource-limits-unverified", "podman-cleanup-unverified",
    "podman-image-unverified", "podman-unexpected-id", "podman-manager-unavailable",
    "podman-rootless-pilot-blocked", "podman-info-unverified", "podman-fixture-checkpoint-unverified",
    "public-attestation-bundle-unverified", "public-trusted-root-unavailable", "public-attestation-verification-failed",
})
Blocked = common.Blocked
require = common.require
run_cmd = common.run_cmd
trusted = common.trusted_executable

def image_id(value):
    if ci.CID.fullmatch(value):
        return "sha256:" + value
    require(ci.IID.fullmatch(value), "podman-unexpected-id")
    return value

def numeric_limits(path, memory, tasks, quota_percent):
    try:
        actual_memory = int((path / "memory.max").read_text().strip())
        actual_tasks = int((path / "pids.max").read_text().strip())
        quota, period = map(int, (path / "cpu.max").read_text().split())
    except (OSError, ValueError):
        return False
    return (0 < actual_memory <= memory and 0 < actual_tasks <= tasks
            and 0 < quota * 100 <= period * quota_percent)

def slice_path(uid):
    return Path("/sys/fs/cgroup/user.slice") / f"user-{uid}.slice"

def verify_account():
    user = pwd.getpwnam(ACCOUNT)
    require(user.pw_uid >= 1000 and os.getuid() == os.geteuid() == user.pw_uid
            and os.getgid() == os.getegid() == user.pw_gid
            and set(os.getgroups()) <= {user.pw_gid}
            and Path(user.pw_dir) == HOME and user.pw_shell == "/usr/sbin/nologin"
            and common.private_directory(HOME, user.pw_uid), "dedicated-account-unverified")
    return user.pw_uid

def verify_slice(uid):
    path = slice_path(uid)
    require(numeric_limits(path, 1536 * 1024**2, 192, 60), "dedicated-slice-unverified")
    return path

def verify_container_cgroup(pid, uid, cgroup_base=Path("/sys/fs/cgroup"), proc_base=Path("/proc")):
    require(type(pid) is int and pid > 1, "podman-resource-limits-unverified")
    lines = (proc_base / str(pid) / "cgroup").read_text().splitlines()
    require(len(lines) == 1 and lines[0].startswith("0::/"), "podman-resource-limits-unverified")
    relative = Path(lines[0][4:])
    dedicated = Path("user.slice") / f"user-{uid}.slice"
    require(not relative.is_absolute() and ".." not in relative.parts and relative.is_relative_to(dedicated)
            and relative != dedicated, "podman-resource-limits-unverified")
    require(numeric_limits(cgroup_base / relative, 128 * 1024**2, 32, 25), "podman-resource-limits-unverified")

def private_root(root, uid):
    require(root.parent == HOME and root.name.startswith("pilot-")
            and len(root.name) == 26 and common.private_directory(root, uid), "private-root-unverified")
    return root

def runtime_root(root, uid):
    # Podman 4.9 rejects runroot paths longer than 50 bytes. Keep state
    # beneath the verified private /run/user/UID (not /tmp or a shared path).
    require(root.name.startswith("pilot-") and len(root.name) == 26 and
            all(c in "0123456789abcdef" for c in root.name[6:]), "private-root-unverified")
    path = Path("/run/user") / str(uid) / ("p-" + root.name[6:])
    require(len(os.fsencode(path / "run")) <= 50, "private-root-unverified")
    return path

def pilot_env(root, uid):
    run = Path("/run/user") / str(uid)
    require(common.private_directory(run, uid) and common.own_socket(run / "bus", uid),
            "podman-manager-unavailable")
    return {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(root), "LANG": "C.UTF-8",
            "XDG_RUNTIME_DIR": str(run), "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + str(run / "bus"),
            "XDG_CONFIG_HOME": str(root / "config"), "XDG_DATA_HOME": str(root / "data"),
            "XDG_CACHE_HOME": str(root / "cache"), "REGISTRY_AUTH_FILE": str(root / "auth.json"),
            "DOCKER_CONFIG": str(root / "docker-config"), "GH_CONFIG_DIR": str(root / "gh-config"),
            "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1", "TMPDIR": str(runtime_root(root, uid) / "tmp")}

# These are public synthetic fixture metadata bytes obtained anonymously
# from the GHCR subject/referrer, not game data, credentials or private backup.
BUNDLE_SHA = {
    "a": "85cdf0e6cdcd31771b277843b20bbf5aca97ec5bc2b40a53622493851c432c8c",
    "b": "f1031b8dc4f16452fc367dac3dd05980c093bf8ce56ae527d3c753fd2e41e5d5",
}

def verified_public_files(variant, directory):
    require(variant in BUNDLE_SHA, "invalid-fixture-variant")
    manifest = directory / (variant + "-manifest.json")
    bundle = directory / (variant + "-bundle.json")
    for path, digest in ((manifest, common.DIGESTS[variant][7:]), (bundle, BUNDLE_SHA[variant])):
        data = path.read_bytes()
        require(len(data) <= 65536 and hashlib.sha256(data).hexdigest() == digest,
                "public-attestation-bundle-unverified")
    return manifest, bundle

def verify_public_attestation(variant, root, env):
    manifest, bundle = verified_public_files(variant, Path(__file__).resolve().parent / "attestation")
    # gh's online attestation API requires auth even with a public subject.
    # Obtain fresh TUF-verified public Sigstore roots, then validate the
    # actual manifest bytes with the local bundle. No GitHub or GHCR login.
    trust = root / "trusted-root.jsonl"
    if not trust.exists():
        result = run_cmd([trusted("gh"), "attestation", "trusted-root"], env, 45)
        require(result.returncode == 0 and 0 < len(result.stdout) <= 524288, "public-trusted-root-unavailable")
        with trust.open("x") as handle:
            handle.write(result.stdout)
    result = run_cmd([trusted("gh"), "attestation", "verify", str(manifest),
                      "--bundle", str(bundle), "--custom-trusted-root", str(trust),
                      "--repo", "evilsysadmin/shadowops-infra", "--signer-workflow", common.SIGNER,
                      "--source-ref", "refs/heads/main", "--source-digest", common.SOURCE,
                      "--predicate-type", "https://slsa.dev/provenance/v1", "--format", "json"], env, 45)
    require(result.returncode == 0 and len(result.stdout) <= 2*1024**2, "public-attestation-verification-failed")
    try:
        for record in json.loads(result.stdout):
            verification = record["verificationResult"]
            cert = verification["signature"]["certificate"]
            statement = verification["statement"]
            if str(cert.get("sourceRepositoryIdentifier")) != "1421049151" or str(cert.get("sourceRepositoryOwnerIdentifier")) != "12677236":
                continue
            if statement.get("predicateType") != "https://slsa.dev/provenance/v1":
                continue
            if any(subject.get("name") == common.IMAGE and subject.get("digest", {}).get("sha256") == common.DIGESTS[variant][7:]
                   for subject in statement["subject"]):
                return
    except (ValueError, KeyError, TypeError, AttributeError):
        pass
    raise Blocked("public-attestation-verification-failed")


class PodmanLab(ci.Lab):
    def __init__(self, root, uid):
        self.uid, self.root = uid, private_root(root, uid)
        self.env = pilot_env(root, uid)
        self.key = secrets.token_hex(10)
        self.container = "shadowops-a1-lab-" + self.key
        self.volume = self.container + "-data"
        self.images, self.owned_volume = {}, False
        self.runtime = runtime_root(root, uid)
        self.command = [trusted("podman"), "--remote=false", "--root", str(root / "graph"),
                        "--runroot", str(self.runtime / "run"), "--tmpdir", str(self.runtime / "tmp"),
                        "--storage-driver=vfs", "--cgroup-manager=systemd"]

    def docker(self, *args, allow_missing=False, timeout=30):
        if args[:2] == ("run", "--detach"):
            # Read-only root FS and exactly the original explicit tmpfs/volume.
            args = ("run", "--read-only-tmpfs=false", *args[1:-1], args[-1].removeprefix("sha256:"))
        result = run_cmd([*self.command, *args], self.env, timeout)
        if allow_missing and result.returncode != 0:
            require(any(s in result.stderr.lower() for s in ("no such", "not found", "does not exist", "no container with name")),
                    "ambiguous-rootless-inspection")
            return None
        require(result.returncode == 0 and len(result.stdout) <= (65536 if args[0] == "info" else 8192),
                "podman-info-unverified" if args[0] == "info" else "podman-operation-blocked")
        return result.stdout.strip()

    def verify_isolation(self):
        actual = self.docker("info", "--format", "json")
        try:
            data = json.loads(actual)
            host, store = data["host"], data["store"]
        except (ValueError, KeyError, TypeError):
            raise Blocked("podman-info-unverified") from None
        require(host["security"]["rootless"] is True and host["cgroupVersion"] == "v2"
                and host["cgroupManager"] == "systemd" and store["graphRoot"] == str(self.root / "graph")
                and store["runRoot"] == str(self.runtime / "run") and store["graphDriverName"] == "vfs",
                "podman-isolation-unverified")
        require(not self.docker("ps", "-aq") and not self.docker("images", "-aq")
                and not self.docker("volume", "ls", "-q"), "podman-isolation-unverified")

    def build(self, variant):
        require(variant in common.DIGESTS and variant not in self.images, "invalid-fixture-variant")
        digest = common.DIGESTS[variant]
        ref = common.IMAGE + "@" + digest
        verify_public_attestation(variant, self.root, self.env)
        self.docker("pull", "--platform=linux/arm64", ref, timeout=75)
        actual = self.docker("image", "inspect", "--format",
            '{{.Id}}|{{.Os}}/{{.Architecture}}|{{.Config.User}}|{{index .Config.Labels "org.opencontainers.image.revision"}}|{{index .Config.Labels "io.shadowops.runtime-fixture.variant"}}|{{index .Config.Labels "io.shadowops.runtime-fixture"}}|{{join .RepoDigests ","}}', ref)
        iid, *labels, repo_digests = actual.split("|")
        require(ref in repo_digests.split(",") and labels == ["linux/arm64", "65532:65532", common.SOURCE, variant, "true"],
                "podman-image-unverified")
        self.images[variant] = image_id(iid)
        return self.images[variant]

    def current(self):
        return self.observe(check_limits=True)

    def observe(self, check_limits):
        result = self.docker("container", "inspect", "--format",
            '{{.Id}}|{{index .Config.Labels "'+ci.LABEL+'"}}|{{.Image}}|{{.State.Running}}|{{.State.Pid}}',
            self.container, allow_missing=True)
        if result is None:
            return None
        cid, key, iid, running, pid = result.split("|")
        iid = image_id(iid)
        require(ci.CID.fullmatch(cid) and key == self.key and iid in self.images.values() and running in ("true", "false"),
                "unowned-or-unapproved-container")
        if running == "true" and check_limits:
            verify_container_cgroup(int(pid), self.uid)
        return cid, iid, running == "true"

    def stop(self):
        # Remove only the exact identified fixture even if limits verification
        # failed; failure to prove limits must not prevent bounded cleanup.
        state = self.observe(check_limits=False)
        if state is None:
            return
        if state[2]:
            self.docker("stop", "--time=3", state[0])
        self.docker("rm", state[0])
        require(self.observe(check_limits=False) is None, "podman-cleanup-unverified")

    def cleanup(self):
        super().cleanup()
        for iid in self.images.values():
            self.docker("image", "rm", iid.removeprefix("sha256:"))
        require(not self.docker("ps", "-aq") and not self.docker("images", "-aq")
                and not self.docker("volume", "ls", "-q"), "podman-cleanup-unverified")

def inner(root, unit):
    uid = verify_account()
    private_root(root, uid)
    verify_slice(uid)
    common.limits(Path("/proc/self/cgroup").read_text(), unit)
    for name in ("config", "cache", "data", "docker-config", "gh-config"):
        (root / name).mkdir(mode=0o700)
    runtime = runtime_root(root, uid)
    require(common.private_directory(runtime, uid), "private-root-unverified")
    (runtime / "tmp").mkdir(mode=0o700)
    tempfile.tempdir = str(runtime / "tmp")
    lab = PodmanLab(root, uid)
    lab.verify_isolation()
    try:
        ci.run(lab)
    except Blocked:
        raise
    except RuntimeError:
        raise Blocked("podman-fixture-checkpoint-unverified") from None
    verify_slice(uid)
    print(INNER_ACK)

def outer():
    uid = verify_account()
    require(os.uname().machine == "aarch64", "not-arm64")
    verify_slice(uid)
    mem = int(next(row.split()[1] for row in Path("/proc/meminfo").read_text().splitlines() if row.startswith("MemAvailable:")))
    require(mem >= 3072*1024 and shutil.disk_usage(HOME).free >= 4*1024**3, "host-capacity-insufficient")
    root = HOME / ("pilot-" + secrets.token_hex(10))
    root.mkdir(mode=0o700)
    runtime = runtime_root(root, uid)
    runtime.mkdir(mode=0o700)
    unit = "shadowops-a1-rootless-" + secrets.token_hex(10) + ".service"
    env = pilot_env(root, uid)
    success = False
    try:
        result = run_cmd([trusted("systemd-run"), "--user", "--wait", "--collect", "--pipe", "--quiet",
            "--unit="+unit, "--property=MemoryMax=1G", "--property=CPUQuota=50%",
            "--property=TasksMax=128", "--property=RuntimeMaxSec=240s", "--property=TimeoutStopSec=15s",
            "--property=KillMode=control-group", "--property=Delegate=yes",
            "/usr/bin/python3", "-I", "-B", str(Path(__file__).resolve()), "--inner", str(root), unit], env, 265)
        if result.returncode != 0 or INNER_ACK not in result.stdout.splitlines():
            reasons = [line[len(PREFIX):] for line in result.stdout.splitlines() if line.startswith(PREFIX)]
            raise Blocked(reasons[0] if len(reasons) == 1 and reasons[0] in REASONS else "podman-rootless-pilot-blocked")
        success = True
    finally:
        run_cmd([trusted("systemctl"), "--user", "stop", unit], env, 20)
        show = run_cmd([trusted("systemctl"), "--user", "show", unit, "-p", "ActiveState", "--value"], env, 10)
        require(show.stdout.strip() in ("inactive", "failed") and "Failed to connect" not in show.stderr,
                "podman-cleanup-unverified")
        # Never delete a private store whose containers may still be running.
        # A failed experiment leaves its private directory for reviewed cleanup.
        if success:
            shutil.rmtree(root)
            shutil.rmtree(runtime)
            require(not root.exists() and not runtime.exists(), "podman-cleanup-unverified")
    print(PODMAN_ACK)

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
        reason = str(exc)
        print(PREFIX + (reason if reason in REASONS else "podman-rootless-pilot-blocked"))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, RuntimeError):
        print(PREFIX + "podman-rootless-pilot-blocked")
    return 1

if __name__ == "__main__":
    raise SystemExit(main())
