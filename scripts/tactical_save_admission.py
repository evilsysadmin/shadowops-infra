"""Read-only admission of the ARM64 save runtime artifact. No deploy or image load."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import stat
import urllib.parse
import zipfile

from tactical_source_admission import AdmissionError, SOURCE, SHA, DIGEST

MAX_IMAGE = 150 * 1024 * 1024
MAX_ZIP = MAX_IMAGE + 64 * 1024
IMAGE = "tactical-save.tar.gz"
RECEIPT = "receipt.json"
REQUIRED_IMAGE = {
    "Build native ARM64 runtime candidate",
    "Verify architecture and non-root runtime",
    "Record verified ARM64 image candidate",
    "Verify packaged image round trip",
    "Upload verified ARM64 image candidate",
}
REQUIRED_MONGO = {"Exercise actual HTTP listener and majority Mongo storage"}


def inventory(reader, path, key):
    result = reader.get(path)
    rows = result.get(key) if isinstance(result, dict) else None
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise AdmissionError("Invalid runtime CI inventory: " + key)
    return rows


def green_job(reader, sha, workflow, job_name, required):
    query = urllib.parse.urlencode({"head_sha": sha, "branch": "main", "event": "push", "per_page": 50})
    runs = inventory(reader, f"/repos/{SOURCE}/actions/workflows/{workflow}/runs?" + query, "workflow_runs")
    for run in runs:
        if (run.get("head_sha"), run.get("head_branch"), run.get("event"), run.get("status"), run.get("conclusion")) != (sha, "main", "push", "completed", "success"):
            continue
        run_id = run.get("id")
        if type(run_id) is not int or run_id <= 0:
            continue
        jobs = inventory(reader, f"/repos/{SOURCE}/actions/runs/{run_id}/jobs?per_page=100", "jobs")
        matching = [job for job in jobs if job.get("name") == job_name]
        if len(matching) != 1:
            continue
        job = matching[0]
        if job.get("status") != "completed" or job.get("conclusion") != "success" or not job.get("completed_at"):
            continue
        passed = {step.get("name") for step in job.get("steps", []) if step.get("status") == "completed" and step.get("conclusion") == "success"}
        if required <= passed:
            return run_id
    raise AdmissionError("Missing complete runtime CI evidence: " + workflow)


def admit(reader, sha):
    # Explicit, immutable main-push runtime revision. Frontend-only main pushes
    # do not require a new runtime artifact. Selection is an operator decision;
    # caller must separately establish that this backend version is desired.
    if not isinstance(sha, str) or not SHA.fullmatch(sha):
        raise AdmissionError("Exact runtime revision required")
    image_run = green_job(reader, sha, "save-image-ci.yml", "image-contract", REQUIRED_IMAGE)
    mongo_run = green_job(reader, sha, "mongo-save-ci.yml", "mongo-integration", REQUIRED_MONGO)
    artifacts = inventory(reader, f"/repos/{SOURCE}/actions/runs/{image_run}/artifacts?per_page=100", "artifacts")
    matches = [a for a in artifacts if a.get("name") == "tactical-save-arm64-" + sha]
    if len(matches) != 1:
        raise AdmissionError("Unique ARM64 runtime artifact required")
    a = matches[0]
    if (a.get("expired") is not False or type(a.get("id")) is not int or a["id"] <= 0
            or type(a.get("size_in_bytes")) is not int or not 0 < a["size_in_bytes"] <= MAX_ZIP
            or not isinstance(a.get("digest"), str) or not DIGEST.fullmatch(a["digest"])):
        raise AdmissionError("Runtime artifact missing digest, expired or oversized")
    return {"source_sha": sha, "image_run_id": image_run, "mongo_run_id": mongo_run,
            "artifact_id": a["id"], "artifact_digest": a["digest"]}


def hash_stream(stream):
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(chunk)
    return digest.hexdigest()


def verify_archive(path: Path, sha: str, digest: str):
    if not SHA.fullmatch(sha) or not DIGEST.fullmatch(digest):
        raise AdmissionError("Exact runtime revision and archive digest required")
    try:
        if not path.is_file() or path.stat().st_size > MAX_ZIP:
            raise AdmissionError("Runtime ZIP missing or oversized")
        with path.open("rb") as stream:
            if "sha256:" + hash_stream(stream) != digest:
                raise AdmissionError("Runtime ZIP digest mismatch")
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            if len(entries) != 2 or {entry.filename for entry in entries} != {IMAGE, RECEIPT}:
                raise AdmissionError("Unexpected runtime artifact contents")
            for entry in entries:
                limit = MAX_IMAGE if entry.filename == IMAGE else 4096
                if entry.is_dir() or stat.S_ISLNK(entry.external_attr >> 16) or not 0 < entry.file_size <= limit:
                    raise AdmissionError("Unsafe runtime artifact entry")
            receipt = json.loads(archive.read(RECEIPT))
            if (not isinstance(receipt, dict) or set(receipt) != {"schema", "source_sha", "architecture", "image_id", "archive_sha256"}
                    or type(receipt["schema"]) is not int or receipt["schema"] != 1
                    or receipt["source_sha"] != sha or receipt["architecture"] != "arm64"
                    or not isinstance(receipt["image_id"], str) or not DIGEST.fullmatch(receipt["image_id"])
                    or not isinstance(receipt["archive_sha256"], str)
                    or not DIGEST.fullmatch("sha256:" + receipt["archive_sha256"])):
                raise AdmissionError("Invalid runtime receipt")
            with archive.open(IMAGE) as stream:
                if hash_stream(stream) != receipt["archive_sha256"]:
                    raise AdmissionError("Runtime image archive digest mismatch")
            return receipt
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError) as exc:
        if isinstance(exc, AdmissionError):
            raise
        raise AdmissionError("Unreadable runtime artifact") from None
