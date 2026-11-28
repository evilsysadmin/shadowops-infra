#!/usr/bin/env python3
"""Read-only admission for Cyber Radar. No cloud writes or extraction."""
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
import zipfile

SOURCE = "evilsysadmin/shadowops-cyber-radar"
FILES = frozenset({
    ".nojekyll", "_headers", "index.html", "radar.css", "data/editions.js",
    "lib/domains.js", "lib/editorial-contract.js", "lib/radar-ui.js",
    "lib/trends.js", "lib/validation.js",
})
STEPS = frozenset({
    "Run node --test tests/*.test.cjs",
    "Run python3 -m unittest discover -s tests -p 'test_*.py'",
    "Run node scripts/build-static.cjs dist",
    "Run node tests/browser-smoke.cjs",
    "Build and verify immutable release candidate",
    "Upload verified static candidate",
})
SHA = re.compile(r"[a-f0-9]{40}\Z")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
MAX_ZIP = 8 * 1024 * 1024
MAX_CONTENT = 16 * 1024 * 1024

class AdmissionError(ValueError):
    pass

def require(condition, message):
    if not condition:
        raise AdmissionError(message)

def sha_ok(sha):
    return isinstance(sha, str) and SHA.fullmatch(sha)

def digest_ok(digest):
    return isinstance(digest, str) and DIGEST.fullmatch(digest)

def positive(value):
    return type(value) is int and value > 0

def admit(branch, run, jobs, artifacts, expected_sha, final_branch):
    """Evaluate evidence from authenticated GitHub API reads, not caller assertions."""
    require(sha_ok(expected_sha), "Exact source SHA required")
    for b in (branch, final_branch):
        require(b.get("name") == "main" and b.get("protected") is True and
                b.get("commit", {}).get("sha") == expected_sha,
                "Main must be protected and match exact SHA")
    require(run.get("head_sha") == expected_sha and run.get("head_branch") == "main"
            and run.get("event") == "push" and run.get("status") == "completed"
            and run.get("conclusion") == "success" and run.get("path") == ".github/workflows/ci.yml"
            and run.get("repository", {}).get("full_name") == SOURCE
            and run.get("head_repository", {}).get("full_name") == SOURCE
            and positive(run.get("id")), "Exact green main CI push required")
    matching = [j for j in jobs if j.get("name") == "validate"]
    require(len(matching) == 1, "Unique CI job required")
    job = matching[0]
    require(job.get("run_id") == run["id"] and job.get("head_sha") == expected_sha
            and job.get("status") == "completed" and job.get("conclusion") == "success",
            "CI job mismatch")
    passed = {s.get("name") for s in job.get("steps", [])
              if s.get("status") == "completed" and s.get("conclusion") == "success"}
    require(STEPS <= passed, "Required CI step missing or skipped")
    matching = [x for x in artifacts if x.get("name") == "radar-static-" + expected_sha]
    require(len(matching) == 1, "Unique release artifact required")
    artifact = matching[0]
    require(artifact.get("expired") is False and positive(artifact.get("id"))
            and positive(artifact.get("size_in_bytes")) and artifact["size_in_bytes"] <= MAX_ZIP
            and digest_ok(artifact.get("digest")), "Artifact expired, invalid or oversized")
    return {"source_sha": expected_sha, "run_id": run["id"],
            "artifact_id": artifact["id"], "artifact_digest": artifact["digest"]}

def verify_zip(path, expected_sha, expected_digest):
    require(sha_ok(expected_sha) and digest_ok(expected_digest), "Exact SHA and ZIP digest required")
    path = Path(path)
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= MAX_ZIP,
            "ZIP missing or oversized")
    raw = path.read_bytes()
    require("sha256:" + hashlib.sha256(raw).hexdigest() == expected_digest, "ZIP digest mismatch")
    # Work from the exact verified bytes, with no filesystem extraction.
    import io
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            infos = z.infolist()
            expected = FILES | {"release.json"}
            require(len(infos) == len(expected) and {i.filename for i in infos} == expected,
                    "Unexpected, missing or duplicate ZIP paths")
            require(sum(i.file_size for i in infos) <= MAX_CONTENT, "Expanded ZIP too large")
            for i in infos:
                mode = stat.S_IFMT(i.external_attr >> 16)
                require(not i.is_dir() and mode in (0, stat.S_IFREG) and not (i.flag_bits & 1),
                        "Non-regular or encrypted ZIP entry")
            manifest = json.loads(z.read("release.json"))
            inventory = []
            for name in sorted(FILES):
                data = z.read(name)
                inventory.append({"path": name, "bytes": len(data),
                                  "sha256": hashlib.sha256(data).hexdigest()})
            calculated = hashlib.sha256(json.dumps(inventory, separators=(",", ":")).encode()).hexdigest()
            require(manifest == {"schemaVersion": 1, "repository": SOURCE, "sourceSha": expected_sha,
                                 "files": inventory, "contentSha256": calculated}, "Release manifest mismatch")
            require(z.read(".nojekyll") == b"", "Unexpected .nojekyll contents")
            return {"source_sha": expected_sha, "artifact_digest": expected_digest, "files": len(expected)}
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError, KeyError) as exc:
        if isinstance(exc, AdmissionError):
            raise
        raise AdmissionError("Invalid release ZIP or manifest") from None

if __name__ == "__main__":
    try:
        require(len(sys.argv) == 5 and sys.argv[1] == "verify-zip",
                "Usage: radar_source_admission.py verify-zip ZIP SHA sha256:DIGEST")
        print(json.dumps(verify_zip(sys.argv[2], sys.argv[3], sys.argv[4])))
    except (AdmissionError, OSError) as exc:
        print("RADAR_SOURCE_BLOCKED " + str(exc), file=sys.stderr)
        raise SystemExit(1)
