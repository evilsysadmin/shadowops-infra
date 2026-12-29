"""Fixed registered API-only release primitive (offline candidate, not installed).

A trusted caller must hold the shared durable gate and the existing registered
host lock. No CLI, arbitrary command, provider write, credential read or DNS.
The same primitive switches forward and back; the gate decides which exact
transaction is admissible. It never replays an ambiguous switch.
"""
from pathlib import Path
import json

import a1_component_consumer as component
import project_registered_backend as backend
import project_registered_backend_first as first
import project_registered_backend_host_plan as host

LANES = {"registered-tactics": "tactics-of-matthias", "registered-tactical": "tactical-shadowops"}


def require(ok, reason):
    component.pkg.require(ok, reason)


def contract_digest(project, root):
    """Same semantic contract as the legacy Tactics reader, for either profile."""
    values = {}
    for path in (f"config/projects/{project}.json",f"config/registered-backends/{project}.json"):
        data=json.loads((root/path).read_bytes(),object_pairs_hook=component.pkg.unique)
        require(data.get("project")==project and data.get("environment")=="staging","registered-contract-target")
        values[path]=data
    path=f"config/projects/{project}.json"
    keys=("schema_version","project","environment","source","identity","backend","persistence")
    values[path]={k:values[path][k] for k in keys}
    return component.pkg.digest(json.dumps(values,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode())


def compose_bytes(project, release, root):
    return (json.dumps(backend.compose(project,release["source_sha"],release["image_digest"],root=root),
                       sort_keys=True)+"\n").encode()


def read_compose(spec):
    return component.read_file(Path(spec["runtime"])/"compose.json",0,65536,mode=0o600)


def replace_compose(spec, expected, candidate):
    path=Path(spec["runtime"])/"compose.json"
    component.trusted_path(path.parent,0,0o700,directory=True)
    require(read_compose(spec)==expected,"registered-compose-predecessor-changed")
    component.atomic(path,candidate,0o600,replace=True)
    require(read_compose(spec)==candidate,"registered-compose-write-unverified")


def verify_cached_images(spec, release, *, runner=host.docker):
    """No registry write/pull in switch. Both exact images must be pre-staged."""
    ref=spec["image"]+"@"+release["image_digest"]
    rows=host.list_rows(runner,["docker","image","inspect","--format",
                          host.projection(host.IMAGE_FIELDS),ref])
    require(len(rows)==1 and set(rows[0])==set(host.IMAGE_FIELDS),"registered-image-cache-unverified")
    row=rows[0]
    require(isinstance(row["id"],str) and backend.DIGEST.fullmatch(row["id"])
            and row["os"]=="linux" and row["architecture"]=="arm64"
            and row["revision"]==release["source_sha"] and isinstance(row["digests"],list)
            and ref in row["digests"],"registered-image-cache-unverified")


def exact_running_identity(spec, release, *, runner=host.docker):
    """Identity/configuration only, usable when candidate health is failing."""
    host.shared.verify_shared_a1_containers(runner)
    ids=host.runtime_census(spec,runner)
    # Both immutable identities and network/resource protections still apply.
    return {role:(ident,host.verify_service(runner,spec,ident,role,release["source_sha"],release["image_digest"]))
            for role,ident in ids.items()}


def switch(lane, previous, desired, root, *, read=read_compose, replace=replace_compose,
           cached=verify_cached_images, identity=exact_running_identity, compose=first.compose_call,
           ready=first.wait_ready):
    """Only switch the registered API; no tunnel recreation or persisted data restore.

    Exact matching descriptors and cached predecessor are prerequisites, not
    a permission grant. Contract changes need separate expand/contract.
    """
    require(lane in LANES,"registered-lane-not-admitted")
    project=LANES[lane];spec=backend.target(project,root)
    contract=contract_digest(project,root)
    require(previous["contract_digest"]==desired["contract_digest"]==contract,
            "registered-contract-change-blocked")
    old,new=compose_bytes(project,previous,root),compose_bytes(project,desired,root)
    require(old!=new and read(spec)==old,"registered-compose-predecessor-unverified")
    observed=identity(spec,previous)
    cached(spec,previous);cached(spec,desired)
    require(identity(spec,previous)==observed and read(spec)==old,"registered-predecessor-changed")
    replace(spec,old,new)
    # The existing helper uses up -d --no-deps --no-build --pull never api.
    # No down, tunnel op or volume operation in this adapter.
    compose(spec,"start-api")
    require(ready(project,desired["source_sha"],root=root)==
            {"project":project,"source_sha":desired["source_sha"],"ready":True},
            "registered-switch-readiness-unverified")
    after=identity(spec,desired)
    require(after["tunnel"]==observed["tunnel"] and read(spec)==new,
            "registered-switch-projection-unverified")
    require(identity(spec,desired)==after,"registered-switch-projection-changed")
    return "registered-api-ready"
