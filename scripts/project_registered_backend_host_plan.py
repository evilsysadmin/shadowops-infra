"""Read-only admission for a first registered backend on the shared A1.

No Docker mutation, Vault access, tunnels or publication. Reject an existing
project: updates require a separate predecessor/rollback contract.
"""
from __future__ import annotations

import json
import os
import stat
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


RUNTIME_ID = re.compile(r"[a-f0-9]{64}\Z")
# Deliberately projected fields; never request all of .Config or .State.
CONTAINER_FIELDS = {
    "id": ".Id", "image": ".Image", "reference": ".Config.Image",
    "running": ".State.Running", "user": ".Config.User",
    "readonly": ".HostConfig.ReadonlyRootfs", "privileged": ".HostConfig.Privileged",
    "memory": ".HostConfig.Memory", "cpu": ".HostConfig.NanoCpus",
    "pids": ".HostConfig.PidsLimit", "security": ".HostConfig.SecurityOpt",
    "caps": ".HostConfig.CapDrop", "cap_add": ".HostConfig.CapAdd",
    "ports": ".HostConfig.PortBindings", "mount_count": "(len .Mounts)",
    "network_mode": ".HostConfig.NetworkMode", "restart": ".HostConfig.RestartPolicy.Name",
}
REGISTERED_CONTAINER_FIELDS={**CONTAINER_FIELDS,"networks":".NetworkSettings.Networks"}
IMAGE_FIELDS = {
    "id": ".Id", "digests": ".RepoDigests", "os": ".Os", "architecture": ".Architecture",
    "revision": '(index .Config.Labels "org.opencontainers.image.revision")',
}


class AdoptionBlocked(ValueError):
    pass


def runtime_require(condition, reason):
    if not condition:
        raise AdoptionBlocked(reason)


def projection(fields):
    def render(key,value):
        # Images without labels are valid (notably the tunnel). Docker's Go
        # template index of null is an error; return JSON null for that case.
        if key=="revision" and value==IMAGE_FIELDS["revision"]:
            return '{{if .Config.Labels}}{{json '+value+'}}{{else}}null{{end}}'
        return "{{json "+value+"}}"
    return "{" + ",".join(json.dumps(key) + ":" + render(key,value)
                          for key, value in fields.items()) + "}"


def list_rows(runner, args):
    raw = output(runner, args)
    try:
        rows = [json.loads(line, object_pairs_hook=runtime_unique)
                for line in raw.splitlines() if line.strip()]
        runtime_require(len(rows) <= shared.MAX_CONTAINERS and all(isinstance(row, dict) for row in rows),
                "inventory-unverified")
        return rows
    except (ValueError, TypeError, RecursionError):
        raise AdoptionBlocked("inventory-unverified") from None


def inspect(runner, kind, ident, fields):
    runtime_require(RUNTIME_ID.fullmatch(ident.removeprefix("sha256:")) is not None, "invalid-local-id")
    rows = list_rows(runner, ["docker", "inspect", "--type", kind, "--format", projection(fields), ident])
    runtime_require(len(rows) == 1 and set(rows[0]) == set(fields), "projected-inspect-unverified")
    return rows[0]


def runtime_census(spec, runner):
    rows = list_rows(runner, ["docker", "ps", "--all", "--no-trunc", "--format", projection({"ID": ".ID", "Labels": ".Labels"})])
    ids = set()
    selected = {}
    for row in rows:
        ident = row.get("ID")
        runtime_require(isinstance(ident, str) and RUNTIME_ID.fullmatch(ident) and ident not in ids,
                "inventory-id-unverified")
        ids.add(ident)
        project, service = shared._compose_labels(row.get("Labels"))
        if project == spec["service"]:
            runtime_require(service in ("api", "tunnel") and service not in selected, "duplicate-or-foreign-service")
            selected[service] = ident
    runtime_require(set(selected) == {"api", "tunnel"}, "missing-predecessor-service")
    # Include stopped containers: a foreign configured bind is a collision.
    raw = output(runner, ["docker", "inspect", "--type", "container", "--format",
                              "{{json .HostConfig.PortBindings}}", *sorted(ids)])
    entries = raw.splitlines()
    runtime_require(len(entries) == len(ids), "binding-inventory-unverified")
    for ident, entry in zip(sorted(ids), entries):
        value = json.loads(entry, object_pairs_hook=runtime_unique)
        runtime_require(value is None or isinstance(value, dict), "binding-inventory-unverified")
        for target, binds in (value or {}).items():
            runtime_require(binds is None or isinstance(binds, list), "binding-inventory-unverified")
            for bind in binds or ():
                runtime_require(isinstance(bind, dict) and isinstance(bind.get("HostPort"), str)
                        and bind["HostPort"].isascii() and bind["HostPort"].isdecimal()
                        and isinstance(bind.get("HostIp"), str), "binding-inventory-unverified")
                if int(bind["HostPort"]) == spec["loopback_port"]:
                    runtime_require(ident == selected["api"] and target == "8080/tcp"
                            and bind["HostIp"] == "127.0.0.1", "predecessor-port-collision")
    return selected


def verify_service(runner, spec, ident, role, source, digest):
    row = inspect(runner, "container", ident, REGISTERED_CONTAINER_FIELDS)
    reference = spec["image"] + "@" + digest if role == "api" else backend.TUNNEL_IMAGE
    ports = {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(spec["loopback_port"])}]} if role == "api" else {}
    runtime_require(row["id"] == ident and row["reference"] == reference and row["running"] is True,
            "predecessor-runtime-identity")
    runtime_require(row["user"] == "65532:65532" and row["readonly"] is True and row["privileged"] is False
            and row["memory"] == spec[role+"_memory_mib"]*1024**2
            and row["cpu"] == spec[role+"_cpu_millis"]*10**6
            and row["pids"] == (128 if role == "api" else 64)
            and row["security"] == ["no-new-privileges:true"] and row["caps"] == ["ALL"]
            and not row["cap_add"] and row["mount_count"] == 0
            and (row["ports"] or {}) == ports and row["network_mode"] == spec["network"]
            and isinstance(row["networks"],dict) and set(row["networks"])=={spec["network"]}
            and row["restart"] == "unless-stopped",
            "predecessor-runtime-drift")
    image = inspect(runner, "image", row["image"], IMAGE_FIELDS)
    runtime_require(image["id"] == row["image"] and image["os"] == "linux" and image["architecture"] == "arm64"
            and isinstance(image["digests"], list) and reference in image["digests"]
            and (role != "api" or image["revision"] == source), "predecessor-image-drift")
    # Digest binding is not GitHub provenance; independently verify before adoption.
    return image["id"]


def runtime_unique(pairs):
    value={}
    for key,item in pairs:
        runtime_require(key not in value, "duplicate-key")
        value[key]=item
    return value


def runtime_projection(project, source, digest, root, *, runner=docker, ready=backend.verify_local_api):
    """Fixed projected runtime identity; no state or credential changes."""
    spec=backend.target(project, root)
    shared.verify_shared_a1_containers(runner)
    first=runtime_census(spec, runner)
    images={role:verify_service(runner,spec,ident,role,source,digest) for role,ident in first.items()}
    runtime_require(ready(project,source,root=root)==
                    {"project":project,"source_sha":source,"ready":True},"predecessor-not-ready")
    shared.verify_shared_a1_containers(runner)
    runtime_require(runtime_census(spec,runner)==first,"predecessor-changed")
    runtime_require({role:verify_service(runner,spec,ident,role,source,digest)
                      for role,ident in first.items()}==images,"predecessor-changed")


def trusted_receipt_parent(path):
    for parent in (path,*path.parents):
        info=parent.lstat()
        runtime_require(stat.S_ISDIR(info.st_mode) and info.st_uid==0
                        and not info.st_mode&0o022,"first-receipt-unverified")
    runtime_require(stat.S_IMODE(path.lstat().st_mode)==0o700,"first-receipt-unverified")


def private_first_receipt(path, *, check_parent=trusted_receipt_parent, owner=0):
    """Read only the fixed first-release receipt, never api.env/tunnel.env."""
    try:
        check_parent(path.parent)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        with os.fdopen(fd,"rb") as stream:
            info=os.fstat(stream.fileno())
            runtime_require(stat.S_ISREG(info.st_mode) and info.st_uid==owner
                            and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600
                            and 0<info.st_size<=4096,"first-receipt-unverified")
            raw=stream.read(4097)
            runtime_require(len(raw)==info.st_size,"first-receipt-unverified")
            return json.loads(raw,object_pairs_hook=runtime_unique)
    except (OSError,ValueError,TypeError,RecursionError):
        raise AdoptionBlocked("first-receipt-unverified") from None


def observe_existing(project, source, digest, root, *, receipt=private_first_receipt,
                     projection=runtime_projection):
    """Exact first receipt plus independently inspected, currently running images.

    This does not grant first/update/publication permission or attest an
    authenticated restore. Historical Infra revision need not be today's main.
    """
    spec=backend.target(project,root)
    path=Path("/var/lib/shadowops")/spec["service"]/"first-release.json"
    value=receipt(path)
    expected={"schema_version":1,"project":project,"environment":"staging",
              "source_sha":source,"digest":digest,"api_ready":True,
              "tunnel_running":True,"publication_verified":False}
    runtime_require(isinstance(value,dict) and set(value)==set(expected)|{"infra_sha"}
                    and all(type(value[k]) is type(v) and value[k]==v for k,v in expected.items())
                    and isinstance(value["infra_sha"],str) and backend.SHA.fullmatch(value["infra_sha"]),
                    "first-receipt-unverified")
    projection(project,source,digest,root)
    runtime_require(receipt(path)==value,"first-receipt-changed")
    return {"project":project,"environment":"staging","first_backend_feasible":False,
            "first_receipt_verified":True,"image_digest_verified":True,"runtime_projection":"matched",
            "ready":True,"writes":0,"deployment_authorized":False,"publication_authorized":False}
