#!/usr/bin/env python3
"""Read-only desired/observed comparison for one existing staging backend.

Consumes only the canonical fixed OCI runtime observation. This is shadow
adoption, not live release authorization, image attestation or host access.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
DESIRED = "config/a1-runtime-shadow/tactics-of-matthias.json"
CONTRACTS = ("config/projects/tactics-of-matthias.json", "config/registered-backends/tactics-of-matthias.json")
SHA = re.compile(r"[a-f0-9]{40}\Z")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
REQUEST = re.compile(r"[1-9][0-9]{0,18}\Z")
MARKER = re.compile(r"SHADOWOPS_A1_STAGING_RUNTIME_OBSERVED service=tactics-api source_sha=([a-f0-9]{40}) ready=true image_attestation=not-verified authenticated_gameplay=not-verified host_mutations=none\Z")
FIELDS = {"schema", "mode", "environment", "project", "publisher", "source_sha", "image_repository",
          "image_digest", "contract_digest", "candidate_build_run", "backend_first_run", "backend_dns_run"}
MAX_JSON = 16384


class ShadowBlocked(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise ShadowBlocked(reason)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate-key")
        result[key] = value
    return result


def read_json(root, relative):
    path = root / relative
    require(path.is_file() and not path.is_symlink(), "invalid-descriptor-path")
    with path.open("rb") as stream:
        raw = stream.read(MAX_JSON+1)
    require(len(raw) <= MAX_JSON, "descriptor-too-large")
    try:
        value = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, UnicodeError, RecursionError):
        raise ShadowBlocked("invalid-descriptor-json") from None
    require(isinstance(value, dict), "invalid-descriptor")
    return value


def desired(root=ROOT):
    data = read_json(root, DESIRED)
    require(set(data) == FIELDS and type(data["schema"]) is int and data["schema"] == 1
            and data["mode"] == "shadow-only" and data["environment"] == "staging"
            and data["project"] == "tactics-of-matthias" and data["publisher"] == "legacy-registered-backend"
            and data["image_repository"] == "ghcr.io/evilsysadmin/tactics-api", "unsupported-shadow-target")
    require(isinstance(data["source_sha"], str) and SHA.fullmatch(data["source_sha"]), "invalid-desired-source")
    require(all(isinstance(data[key], str) and DIGEST.fullmatch(data[key]) for key in ("image_digest", "contract_digest")), "invalid-desired-digest")
    require(all(type(data[key]) is int and 0 < data[key] < 10**19 for key in ("candidate_build_run", "backend_first_run", "backend_dns_run")), "invalid-desired-evidence-reference")
    return data


def contract_digest(root=ROOT):
    values = {relative: read_json(root, relative) for relative in CONTRACTS}
    for value in values.values():
        require(value.get("project") == "tactics-of-matthias" and value.get("environment") == "staging", "unexpected-contract-target")
    # Detect backend/Identity/persistence drift without treating frontend-only
    # releases or presentation changes as a runtime policy change.
    project=values[CONTRACTS[0]]
    keys=("schema_version","project","environment","source","identity","backend","persistence")
    require(all(key in project for key in keys), "incomplete-backend-contract")
    values[CONTRACTS[0]]={key:project[key] for key in keys}
    return "sha256:" + hashlib.sha256(json.dumps(values, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


def compare(observation, request, infra, *, root=ROOT):
    require(REQUEST.fullmatch(request) and SHA.fullmatch(infra), "invalid-request-binding")
    lines=observation.splitlines()
    match=MARKER.fullmatch(lines[0]) if len(lines)==1 else None
    require(match is not None, "invalid-observation")
    spec=desired(root)
    fingerprint=contract_digest(root)
    source=match.group(1)
    status = ("contract-drift" if fingerprint != spec["contract_digest"] else
              "source-drift" if source != spec["source_sha"] else "source-current-shadow")
    # The source-reported identity alone cannot attest the loaded image, exact
    # mounted private config or authenticated game state. Deliberately never
    # return a deployable/fully converged state from these inputs.
    return {"schema":1,"mode":"shadow-only","environment":"staging","project":spec["project"],
            "publisher":spec["publisher"],"status":status,"request_id":request,"infra_sha":infra,
            "desired_source_sha":spec["source_sha"],"observed_source_sha":source,"ready":True,
            "desired_image_digest":spec["image_digest"],"observed_image_attestation":"not-verified",
            "desired_contract_digest":spec["contract_digest"],"catalog_contract_digest":fingerprint,
            "observed_host_contract":"not-verified","authenticated_gameplay":"not-verified",
            "mutation_authorized":False,"writes":0}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request-id",required=True)
    parser.add_argument("--infra-sha",required=True)
    args=parser.parse_args(argv)
    try:
        raw=sys.stdin.buffer.read(2049)
        require(len(raw)<=2048,"observation-too-large")
        result=compare(raw.decode("ascii"),args.request_id,args.infra_sha)
        print("SHADOWOPS_A1_RUNTIME_SHADOW " + json.dumps(result,sort_keys=True,separators=(",",":")))
        return 0 if result["status"]=="source-current-shadow" else 1
    except (ShadowBlocked,OSError,UnicodeError,TypeError,RecursionError):
        print("SHADOWOPS_A1_RUNTIME_SHADOW_BLOCKED",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
