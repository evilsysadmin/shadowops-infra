"""Read-only validation of an explicitly pinned Infra publisher receipt.

The injected reader is restricted by its caller to authenticated GitHub GETs.
No discovery, download transport or publication authority is provided here.
"""
import base64
import hashlib
import io
import json
from types import SimpleNamespace
import zipfile

import project_release_admission as admission
import project_release_promotion as promotion
import tactical_composite_release as composite
import tactical_worker_refresh as refresh

REPO = "evilsysadmin/shadowops-infra"
PREFIX = "/repos/" + REPO
WORKFLOW = ".github/workflows/tactical-staging.yml"
MAX_ZIP = 65536
MAX_JSON = 8192
MAX_WORKER = 500000

def require(condition, message):
    if not condition:
        raise admission.AdmissionError(message)

def valid_id(value):
    return type(value) is int and 0 < value < 10**20

def strict_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate receipt key")
        result[key] = value
    return result

def unpack(raw, digest):
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_ZIP
            and isinstance(digest, str) and admission.DIGEST.fullmatch(digest)
            and "sha256:" + hashlib.sha256(raw).hexdigest() == digest,
            "Receipt archive digest or size mismatch")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            require(len(entries) == 1, "Unique receipt archive entry required")
            item = entries[0]
            require(item.filename == "tactical-composite-receipt.json"
                    and not item.is_dir() and 0 < item.file_size <= MAX_JSON,
                    "Unexpected receipt archive entry")
            with archive.open(item) as file:
                data = file.read(MAX_JSON + 1)
            require(len(data) == item.file_size, "Receipt entry size mismatch")
            value = json.loads(data, object_pairs_hook=strict_object)
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile) as exc:
        raise admission.AdmissionError("Invalid receipt archive") from None
    require(isinstance(value, dict), "Receipt object required")
    return value

def read_worker(reader, sha):
    row = reader.get(PREFIX + "/contents/edge/tactical-identity-gate.mjs?ref=" + sha)
    require(isinstance(row, dict) and row.get("type") == "file"
            and row.get("path") == "edge/tactical-identity-gate.mjs"
            and row.get("encoding") == "base64"
            and type(row.get("size")) is int and 0 < row["size"] <= MAX_WORKER
            and isinstance(row.get("content"), str)
            and len(row["content"]) <= MAX_WORKER * 2, "Invalid reviewed Worker evidence")
    try:
        data = base64.b64decode(row["content"].replace("\n", ""), validate=True)
    except ValueError:
        raise admission.AdmissionError("Invalid Worker encoding") from None
    require(len(data) == row["size"], "Worker size mismatch")
    return hashlib.sha256(data).hexdigest()

def read_publisher_receipt(reader, download, *, run_id, attempt, trusted_head):
    """Read exact successful protected-publisher provenance, advisory only."""
    require(valid_id(run_id) and valid_id(attempt), "Invalid pinned publisher run")
    promotion.require_sha(trusted_head)
    run = reader.get(f"{PREFIX}/actions/runs/{run_id}/attempts/{attempt}")
    repo = run.get("head_repository") if isinstance(run, dict) else None
    require(isinstance(run, dict) and run.get("id") == run_id
            and run.get("run_attempt") == attempt and run.get("path") == WORKFLOW
            and run.get("head_branch") == "main" and run.get("event") in {"push", "schedule", "workflow_dispatch"}
            and run.get("status") == "completed" and run.get("conclusion") == "success"
            and isinstance(repo, dict) and repo.get("full_name") == REPO,
            "Untrusted publisher run")
    infra_sha = promotion.require_sha(run.get("head_sha"))
    require(promotion.distance(reader, SimpleNamespace(repository=REPO), infra_sha, trusted_head) is not None,
            "Publisher revision outside trusted Infra lineage")
    jobs = reader.get(f"{PREFIX}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
    rows = jobs.get("jobs") if isinstance(jobs, dict) else None
    require(isinstance(rows, list) and len(rows) <= 100 and jobs.get("total_count") == len(rows),
            "Incomplete publisher jobs")
    matching = [job for job in rows if isinstance(job, dict) and job.get("name") == "publish"]
    require(len(matching) == 1, "Unique publisher job required")
    job = matching[0]
    steps = job.get("steps")
    required = {"Publish reviewed protected candidate", 'Run python3 scripts/tactical_staging_publish.py smoke-guest',
                'Run python3 scripts/tactical_staging_publish.py release-verify "$SOURCE_SHA"',
                "Record verified publisher composite receipt", "Retain publisher composite receipt (advisory only)"}
    require(job.get("status") == "completed" and job.get("conclusion") == "success"
            and isinstance(steps, list)
            and required.issubset({s.get("name") for s in steps if isinstance(s, dict)
                    and s.get("status") == "completed" and s.get("conclusion") == "success"}),
            "Publisher proof steps missing")
    result = reader.get(f"{PREFIX}/actions/runs/{run_id}/artifacts?per_page=100")
    rows = result.get("artifacts") if isinstance(result, dict) else None
    require(isinstance(rows, list) and len(rows) <= 100 and result.get("total_count") == len(rows),
            "Incomplete receipt inventory")
    name = f"tactical-composite-receipt-{run_id}-{attempt}"
    matches = [row for row in rows if isinstance(row, dict) and row.get("name") == name]
    require(len(matches) == 1, "Unique pinned receipt required")
    artifact = matches[0]
    origin = artifact.get("workflow_run")
    require(valid_id(artifact.get("id")) and artifact.get("expired") is False
            and type(artifact.get("size_in_bytes")) is int and 0 < artifact["size_in_bytes"] <= MAX_ZIP
            and isinstance(artifact.get("digest"), str) and admission.DIGEST.fullmatch(artifact["digest"])
            and isinstance(origin, dict) and origin.get("id") == run_id
            and origin.get("head_sha") == infra_sha and origin.get("head_branch") == "main",
            "Invalid receipt artifact provenance")
    value = unpack(download(artifact["id"]), artifact["digest"])
    return value, infra_sha


def validate_receipt(reader, download, *, run_id, attempt, source_proof, canonical, trusted_head):
    """Return only the prior reviewed Worker digest, not a write permit.

    The caller supplies strict source admission proof and trusted current
    canonical snapshot (deployment UUID + tag).
    """
    value, infra_sha = read_publisher_receipt(reader, download, run_id=run_id,
                                             attempt=attempt, trusted_head=trusted_head)
    sha = promotion.require_sha(source_proof.get("source_sha"))
    digest = source_proof.get("artifact_digest")
    worker = read_worker(reader, infra_sha)
    require(isinstance(canonical, dict) and isinstance(canonical.get("deployment_id"), str)
            and refresh.DEPLOYMENT_ID.fullmatch(canonical["deployment_id"])
            and canonical.get("tag") == composite.composite(sha,digest,worker),
            "Prior reviewed Worker does not reconstruct canonical tag")
    expected = {"schema":1,"application":"tactical-shadowops","environment":"staging",
                "source_sha":sha,"source_artifact_digest":digest,"worker_sha256":worker,
                "infra_sha":infra_sha,"infra_run_id":run_id,"infra_run_attempt":attempt,
                "source_run_id":source_proof.get("run_id"),"source_artifact_id":source_proof.get("artifact_id"),
                "canonical":canonical,"authority":"publisher-receipt-not-runtime-attestation"}
    require(valid_id(expected["source_run_id"]) and valid_id(expected["source_artifact_id"])
            and type(value.get("schema")) is int
            and all(type(value.get(k)) is int for k in ("infra_run_id","infra_run_attempt","source_run_id","source_artifact_id"))
            and value == expected, "Receipt identity differs from independent evidence")
    return worker
