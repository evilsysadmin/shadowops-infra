#!/usr/bin/env python3
"""Compare host and live bind-mount inode metadata; never read secret bytes."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys

import a1_atlas_binding_inventory as inventory

FORMAT = inventory.FORMAT[:-1] + ',"pid":{{json .State.Pid}},"started":{{json .State.StartedAt}}}'


class MountBlocked(ValueError):
    pass


def observe(runner=subprocess.run):
    def run(args):
        # Force the local daemon; never interpret a remote daemon PID as local.
        return inventory.command(["docker", "--host", "unix:///var/run/docker.sock", *args], runner)
    ids = run(["ps", "-aq", "--no-trunc", "--filter",
               "label=com.docker.compose.project=" + inventory.PROJECT,
               "--filter", "label=com.docker.compose.service=identity"]).splitlines()
    if len(ids) != 1 or len(ids[0]) != 64 or not inventory.ID.fullmatch(ids[0]):
        raise MountBlocked("identity-missing-or-ambiguous")
    row = json.loads(run(["inspect", "--type", "container", "--format", FORMAT, ids[0]]))
    if not isinstance(row, dict) or row.get("id") != ids[0]:
        raise MountBlocked("identity-inspection-race")
    report = inventory.classify(row)
    pid, started = row.get("pid"), row.get("started")
    if type(pid) is not int or pid <= 1 or not isinstance(started, str) or not started:
        raise MountBlocked("identity-process-unavailable")
    return report, ids[0], pid, started


def process_start(pid):
    # /proc/PID/stat field 22; comm can contain spaces and parentheses.
    raw = Path("/proc", str(pid), "stat").read_text()
    prefix, sep, suffix = raw.rpartition(")")
    fields = suffix.split()
    if not sep or not prefix.startswith(str(pid) + " (") or len(fields) < 20:
        raise MountBlocked("identity-process-unavailable")
    start = fields[19]
    if not start.isdecimal():
        raise MountBlocked("identity-process-unavailable")
    return start


def metadata(path, *, stat_fn=os.lstat):
    info = stat_fn(path)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 65532
            or stat.S_IMODE(info.st_mode) != 0o400
            or not 0 < info.st_size <= 131072):
        raise MountBlocked("untrusted-private-file-metadata")
    return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_uid,
            info.st_gid, info.st_mtime_ns, info.st_ctime_ns)


def host_metadata(path):
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise MountBlocked("untrusted-config-directory")
    return metadata(path)


def mounted_metadata(pid):
    # Only metadata through the container process's root namespace.
    # No docker cp/exec, file open, hash or secret output.
    return metadata(Path("/proc", str(pid), "root") / inventory.TARGET.lstrip("/"))


def audit(observe_fn=observe, start_fn=process_start,
          host_fn=host_metadata, mounted_fn=mounted_metadata):
    first = observe_fn()
    report, _, pid, _ = first
    paths = {label: path for path, label in inventory.KNOWN.items()}
    path = paths.get(report.get("binding"))
    if not path or report["binding"] == "local-policy-path":
        raise MountBlocked("atlas-binding-not-observed")
    start = start_fn(pid)
    host = host_fn(Path(path))
    mounted = mounted_fn(pid)
    if (host_fn(Path(path)) != host or mounted_fn(pid) != mounted
            or start_fn(pid) != start or observe_fn() != first):
        raise MountBlocked("binding-or-process-changed-during-audit")
    same = host == mounted
    return {
        **report,
        "mounted_inode_matches_host": same,
        "status": "same-inode-observed" if same else "mounted-inode-mismatch",
        "mounted_file_contents_verified": False,
        "process_loaded_config_verified": False,
        "apply_admitted": False,
    }


def main():
    if len(sys.argv) != 1 or os.geteuid() != 0:
        print("A1_ATLAS_MOUNT_BLOCKED root-local-no-arguments-required", file=sys.stderr)
        return 2
    try:
        result = audit()
    except MountBlocked as exc:
        print("A1_ATLAS_MOUNT_BLOCKED " + str(exc), file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError):
        print("A1_ATLAS_MOUNT_BLOCKED observation-unavailable", file=sys.stderr)
        return 1
    print("A1_ATLAS_MOUNT_OBSERVED " + json.dumps(result, sort_keys=True))
    return 0 if result["mounted_inode_matches_host"] else 1


if __name__ == "__main__":
    sys.exit(main())
