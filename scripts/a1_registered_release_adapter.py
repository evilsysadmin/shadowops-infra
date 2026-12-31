"""Fixed registered API-only release primitive (offline candidate, not installed).

A trusted caller must hold the shared durable gate and the existing registered
host lock. No CLI, arbitrary command, provider write, credential read or DNS.
The same primitive switches forward and back; the gate decides which exact
transaction is admissible. It never replays an ambiguous switch.
"""
from pathlib import Path
import json
import hashlib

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


# The Tactical image is built from a fixed, reviewed Dockerfile and workflow.
# Only these reviewed immutable build recipes permit component lineage instead
# of whole-game SHA equality. An unknown recipe falls back to the exact-main path.
# #1190 only changed CI admission for identical backend inputs; both recipes
# remain individually pinned and all input-object equality checks still apply.
# #1210 adds dependency-free chapter data to the signed runtime; the new
# recipe requires that exact source blob, and the fixed CI recipe tracks it.
TACTICAL_REPO = "evilsysadmin/tactical-shadowops"
CHAPTER_DOCKERFILE_SHA256 = "fa9f057cad299ddc58ab77b13dced71c66d6a7b036c394986bbe431289289690"
CHAPTER_INPUT = "src/campaignChapters.js"
TACTICAL_BUILD_RECIPE = {
    "server/Dockerfile": frozenset({"56d210db1e0d5a0742aa16488525a32d2058af8324782cee386350d94dc8c840",
                                    CHAPTER_DOCKERFILE_SHA256}),
    ".github/workflows/api.yml": frozenset({
        "aef68d137e3315c78728a179f63d62cd228f727f1f2b5db6fbb3f5d956d0ada0",
        "9844fadca7e8aa7ca80a95fca369d7a57daa3770398f143052b5795364ad0dc0",
        "b594b4d3814bc364031e95e03395b3a50563c49a5c555377b59a9b34eb789d4c",
    }),
}
TACTICAL_INPUTS = {"server", "server/Dockerfile", ".github/workflows/api.yml",
                   "src/operativeRoster.js", "src/operativeIdentity.js", ".dockerignore"}
TACTICAL_OPTIONAL_INPUTS = {CHAPTER_INPUT, ".gitattributes", "src/.gitattributes", ".gitmodules",
                            ".github/.gitattributes", ".github/workflows/.gitattributes"}


def tactical_backend_equivalent(spec, candidate, current, *, get=component.read_public):
    """Prove an immutable, signed API candidate still matches protected main.

    This is not a new image verifier or permission to deploy arbitrary history.
    Caller still verifies both exact image signatures and fences current main.
    For the fixed Tactical recipe, all copied source, dependency inputs,
    Docker context filtering and Git attributes must have identical Git objects.
    Reject non-descendants, unknown recipes, truncated trees or malformed data.
    """
    if (spec.get("source_repository") != TACTICAL_REPO or spec.get("audience") != "tactical" or
            not isinstance(candidate, str) or not backend.SHA.fullmatch(candidate) or
            not isinstance(current, str) or not backend.SHA.fullmatch(current) or candidate == current):
        return False
    api = "https://api.github.com/repos/" + TACTICAL_REPO
    raw = "https://raw.githubusercontent.com/" + TACTICAL_REPO + "/"
    def read_json(url, limit):
        return json.loads(get(url, limit), object_pairs_hook=component.pkg.unique)
    def inputs(revision):
        data = read_json(api + "/git/trees/" + revision + "?recursive=1", 2 * 1024 * 1024)
        rows = data.get("tree")
        require(data.get("truncated") is False and isinstance(rows, list) and 0 < len(rows) <= 8192,
                "tactical-component-tree-unverified")
        found = {}
        for item in rows:
            require(isinstance(item, dict) and isinstance(item.get("path"), str),
                    "tactical-component-tree-unverified")
            name = item["path"]
            if name not in TACTICAL_INPUTS | TACTICAL_OPTIONAL_INPUTS:
                continue
            mode, kind = ("040000", "tree") if name == "server" else ("100644", "blob")
            require(name not in found and item.get("mode") == mode and item.get("type") == kind
                    and isinstance(item.get("sha"), str) and backend.SHA.fullmatch(item["sha"]),
                    "tactical-component-tree-unverified")
            found[name] = item["sha"]
        require(TACTICAL_INPUTS <= set(found), "tactical-component-input-missing")
        return found
    try:
        compare = read_json(api + "/compare/" + candidate + "..." + current + "?per_page=1", 2 * 1024 * 1024)
        require(compare.get("status") == "ahead" and compare.get("behind_by") == 0
                and compare.get("base_commit", {}).get("sha") == candidate
                and compare.get("merge_base_commit", {}).get("sha") == candidate
                and type(compare.get("total_commits")) is int and 0 < compare["total_commits"] <= 100
                and compare.get("ahead_by") == compare["total_commits"], "tactical-component-lineage-unverified")
        source_inputs = inputs(candidate)
        require(source_inputs == inputs(current), "tactical-component-input-changed")
        for name, digests in TACTICAL_BUILD_RECIPE.items():
            digest = hashlib.sha256(get(raw + candidate + "/" + name, 65536)).hexdigest()
            require(digest in digests, "tactical-component-recipe-changed")
            if name == "server/Dockerfile" and digest == CHAPTER_DOCKERFILE_SHA256:
                require(CHAPTER_INPUT in source_inputs, "tactical-component-input-missing")
        return True
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return False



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
