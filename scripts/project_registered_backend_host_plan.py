"""Read-only admission for a first registered backend on the shared A1.

No Docker mutation, Vault access, tunnels or publication. Reject an existing
project: updates require a separate predecessor/rollback contract.
"""
from __future__ import annotations

import json
import platform
import re
import socket
import subprocess
from pathlib import Path

import project_registered_backend as backend
import project_registered_backend_snapshot as snapshot
import shared_a1_host_guard as shared

MIN_REMAINING_MIB = 1024
MIN_DISK_MIB = 2048
DOCKER_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/root"}
ID = re.compile(r"[a-f0-9]{12,64}\Z")


def require(condition, reason):
    if not condition:
        raise snapshot.SnapshotBlocked(reason)


def docker(*args, **kwargs):
    # The existing shared guard calls a compatible subprocess runner. Never
    # permit caller-controlled Docker host/context or expose full inspect Env.
    try:
        result = subprocess.run(["/usr/bin/docker", *args[0][1:]], env=DOCKER_ENV, **kwargs)
        require(result.returncode == 0, "docker-inventory-unavailable")
        return result
    except (OSError, subprocess.TimeoutExpired):
        raise snapshot.SnapshotBlocked("docker-inventory-unavailable") from None


def output(runner, args):
    result = runner(args, capture_output=True, text=True, timeout=20)
    require(result.returncode == 0 and isinstance(result.stdout, str)
            and len(result.stdout.encode()) <= shared.MAX_BYTES, "docker-inventory-unavailable")
    return result.stdout


def census(spec, runner=docker):
    # Existing shared guard protects Chronicles staging/prod and Chess host
    # coexistence, including stopped containers. Add this game's own fence.
    shared.verify_shared_a1_containers(runner)
    lines = output(runner, ["docker", "ps", "--all", "--format", "{{json .}}"]).splitlines()
    require(len(lines) <= shared.MAX_CONTAINERS, "docker-inventory-unavailable")
    rows = [json.loads(line) for line in lines]
    ids = []
    for row in rows:
        require(isinstance(row, dict) and isinstance(row.get("ID"), str) and ID.fullmatch(row["ID"])
                and isinstance(row.get("Labels"), str), "docker-inventory-unavailable")
        project, _ = shared._compose_labels(row["Labels"])
        require(project != spec["service"], "existing-backend-requires-update-admission")
        ids.append(row["ID"])
    require(len(set(ids)) == len(ids), "docker-inventory-unavailable")
    if ids:
        bindings = output(runner, ["docker", "inspect", "--type", "container", "--format",
                                  "{{json .HostConfig.PortBindings}}", *ids]).splitlines()
        require(len(bindings) == len(ids), "docker-inventory-unavailable")
        for raw in bindings:
            value = json.loads(raw)
            require(value is None or isinstance(value, dict), "docker-inventory-unavailable")
            for destinations in (value or {}).values():
                require(destinations is None or isinstance(destinations, list), "docker-inventory-unavailable")
                for destination in destinations or []:
                    require(isinstance(destination, dict) and isinstance(destination.get("HostPort"), str)
                            and destination["HostPort"].isascii() and destination["HostPort"].isdecimal(),
                            "docker-inventory-unavailable")
                    require(int(destination["HostPort"]) != spec["loopback_port"], "backend-port-reserved")
    networks = output(runner, ["docker", "network", "ls", "--format", "{{.Name}}"]).splitlines()
    require(spec["network"] not in networks, "backend-network-already-exists")


def mem_available():
    rows = Path("/proc/meminfo").read_text().splitlines()
    values = [re.fullmatch(r"MemAvailable:\s+(\d+) kB", row) for row in rows if row.startswith("MemAvailable:")]
    require(len(values) == 1 and values[0], "host-memory-unverified")
    return int(values[0].group(1)) // 1024


def free_disk():
    import shutil
    return shutil.disk_usage("/var/lib/docker").free // (1024 * 1024)


def port_free(port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False


def plan_first(project, root, *, inventory=census, memory=mem_available, disk=free_disk,
               architecture=platform.machine, port=port_free, exists=lambda p: p.exists() or p.is_symlink()):
    spec = backend.target(project, root)
    require(architecture() in ("aarch64", "arm64"), "unexpected-host-architecture")
    require(not exists(Path(spec["runtime"])), "existing-backend-requires-update-admission")
    require(not exists(Path("/var/lib/shadowops") / spec["service"]), "existing-backend-requires-update-admission")
    inventory(spec)
    require(port(spec["loopback_port"]), "backend-port-reserved")
    available, storage = memory(), disk()
    reserved = spec["api_memory_mib"] + spec["tunnel_memory_mib"]
    require(type(available) is int and available >= reserved + MIN_REMAINING_MIB, "host-memory-insufficient")
    require(type(storage) is int and storage >= MIN_DISK_MIB, "host-disk-insufficient")
    return {"project": project, "environment": "staging", "first_backend_feasible": True,
            "available_mib": available, "requested_mib": reserved, "disk_free_mib": storage,
            "loopback_port": spec["loopback_port"], "deployment_authorized": False, "writes": 0}
