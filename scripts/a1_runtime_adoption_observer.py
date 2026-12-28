"""Read-only predecessor census for the first A1 staging adoption.

No CLI or sudo capability is installed here. The future trusted adapter must
hold the shared registered-backend lock and independently attest the exact
image provenance. This module never sees container environment variables,
credentials, arbitrary paths or raw Docker output in its returned receipt.
"""
from __future__ import annotations

import json
import re

import a1_runtime_shadow as shadow
import project_registered_backend as backend
import project_registered_backend_host_plan as host
import shared_a1_host_guard as shared

PROJECT = "tactics-of-matthias"
ID = re.compile(r"[a-f0-9]{64}\Z")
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
IMAGE_FIELDS = {
    "id": ".Id", "digests": ".RepoDigests", "os": ".Os", "architecture": ".Architecture",
    "revision": '(index .Config.Labels "org.opencontainers.image.revision")',
}


class AdoptionBlocked(ValueError):
    pass


def require(condition, reason):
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
    raw = host.output(runner, args)
    try:
        rows = [json.loads(line, object_pairs_hook=shadow.unique)
                for line in raw.splitlines() if line.strip()]
        require(len(rows) <= shared.MAX_CONTAINERS and all(isinstance(row, dict) for row in rows),
                "inventory-unverified")
        return rows
    except (ValueError, TypeError, RecursionError):
        raise AdoptionBlocked("inventory-unverified") from None


def inspect(runner, kind, ident, fields):
    require(ID.fullmatch(ident.removeprefix("sha256:")) is not None, "invalid-local-id")
    rows = list_rows(runner, ["docker", "inspect", "--type", kind, "--format", projection(fields), ident])
    require(len(rows) == 1 and set(rows[0]) == set(fields), "projected-inspect-unverified")
    return rows[0]


def census(spec, runner):
    rows = list_rows(runner, ["docker", "ps", "--all", "--no-trunc", "--format", projection({"ID": ".ID", "Labels": ".Labels"})])
    ids = set()
    selected = {}
    for row in rows:
        ident = row.get("ID")
        require(isinstance(ident, str) and ID.fullmatch(ident) and ident not in ids,
                "inventory-id-unverified")
        ids.add(ident)
        project, service = shared._compose_labels(row.get("Labels"))
        if project == spec["service"]:
            require(service in ("api", "tunnel") and service not in selected, "duplicate-or-foreign-service")
            selected[service] = ident
    require(set(selected) == {"api", "tunnel"}, "missing-predecessor-service")
    # Include stopped containers: a foreign configured bind is a collision.
    raw = host.output(runner, ["docker", "inspect", "--type", "container", "--format",
                              "{{json .HostConfig.PortBindings}}", *sorted(ids)])
    entries = raw.splitlines()
    require(len(entries) == len(ids), "binding-inventory-unverified")
    for ident, entry in zip(sorted(ids), entries):
        value = json.loads(entry, object_pairs_hook=shadow.unique)
        require(value is None or isinstance(value, dict), "binding-inventory-unverified")
        for target, binds in (value or {}).items():
            require(binds is None or isinstance(binds, list), "binding-inventory-unverified")
            for bind in binds or ():
                require(isinstance(bind, dict) and isinstance(bind.get("HostPort"), str)
                        and bind["HostPort"].isascii() and bind["HostPort"].isdecimal()
                        and isinstance(bind.get("HostIp"), str), "binding-inventory-unverified")
                if int(bind["HostPort"]) == spec["loopback_port"]:
                    require(ident == selected["api"] and target == "8080/tcp"
                            and bind["HostIp"] == "127.0.0.1", "predecessor-port-collision")
    return selected


def verify_service(runner, spec, ident, role, source, digest):
    row = inspect(runner, "container", ident, CONTAINER_FIELDS)
    reference = spec["image"] + "@" + digest if role == "api" else backend.TUNNEL_IMAGE
    ports = {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(spec["loopback_port"])}]} if role == "api" else {}
    require(row["id"] == ident and row["reference"] == reference and row["running"] is True,
            "predecessor-runtime-identity")
    require(row["user"] == "65532:65532" and row["readonly"] is True and row["privileged"] is False
            and row["memory"] == spec[role+"_memory_mib"]*1024**2
            and row["cpu"] == spec[role+"_cpu_millis"]*10**6
            and row["pids"] == (128 if role == "api" else 64)
            and row["security"] == ["no-new-privileges:true"] and row["caps"] == ["ALL"]
            and not row["cap_add"] and row["mount_count"] == 0
            and (row["ports"] or {}) == ports and row["network_mode"] == spec["network"]
            and row["restart"] == "unless-stopped",
            "predecessor-runtime-drift")
    image = inspect(runner, "image", row["image"], IMAGE_FIELDS)
    require(image["id"] == row["image"] and image["os"] == "linux" and image["architecture"] == "arm64"
            and isinstance(image["digests"], list) and reference in image["digests"]
            and (role != "api" or image["revision"] == source), "predecessor-image-drift")
    # Digest binding is not GitHub provenance; independently verify before adoption.
    return image["id"]


def observe(*, root=shadow.ROOT, runner=host.docker, ready=backend.verify_local_api):
    """Fixed read-only candidate for eventual installed observer; never authorize."""
    desired = shadow.desired(root)
    return observe_predecessor(desired["source_sha"], desired["image_digest"], desired["contract_digest"],
                               root=root, runner=runner, ready=ready)


def observe_predecessor(shadow_source, digest, contract, *, root, runner=host.docker,
                        ready=backend.verify_local_api):
    """Use a trusted, root-owned first-release receipt rather than caller input.

    The installed reader can observe changing source/digest without reinstalling.
    The host entrypoint must validate custody of the receipt and hold the lock.
    This library still makes no authorization or signature claim.
    """
    require(isinstance(shadow_source,str) and backend.SHA.fullmatch(shadow_source)
            and isinstance(digest,str) and backend.DIGEST.fullmatch(digest)
            and isinstance(contract,str) and backend.DIGEST.fullmatch(contract), "invalid-predecessor-receipt")
    spec = backend.target(PROJECT, root)
    require(shadow.contract_digest(root) == contract, "catalog-drift")
    shared.verify_shared_a1_containers(runner)
    first = census(spec, runner)
    images = {role: verify_service(runner, spec, ident, role, shadow_source, digest)
              for role, ident in first.items()}
    require(ready(PROJECT, shadow_source, root=root) ==
            {"project": PROJECT, "source_sha": shadow_source, "ready": True}, "predecessor-not-ready")
    # Detect container replacement and image/contract drift during observation.
    shared.verify_shared_a1_containers(runner)
    require(census(spec, runner) == first, "predecessor-changed")
    require({role: verify_service(runner, spec, ident, role, shadow_source, digest)
             for role, ident in first.items()} == images, "predecessor-changed")
    return {"schema": 1, "project": PROJECT, "environment": "staging", "source_sha": shadow_source,
            "digest": digest, "contract_digest": contract,
            "runtime_projection": "matched", "ready": True, "publisher": "legacy-registered-backend",
            "provenance": "not-verified", "custody": "not-verified", "authenticated_gameplay": "not-verified",
            "mutation_authorized": False, "writes": 0}
