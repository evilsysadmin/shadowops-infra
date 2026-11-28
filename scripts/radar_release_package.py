#!/usr/bin/env python3
"""Offline staging candidate only. No cloud credentials, network, or deployment."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import radar_source_admission as source

EDGE = Path(__file__).resolve().parents[1] / "edge" / "cyberradar-identity-gate.mjs"
AUTH = {"provider": "shadowops-id", "audience": "cyberradar", "required": True}
HOST = "staging.cyberradar.shadowops.dpdns.org"

def payload(archive, sha, digest):
    _, files = source.verified_zip(archive, sha, digest)
    edge = EDGE.read_bytes()
    source.require(0 < len(edge) <= 200_000, "Invalid trusted edge")
    files["_worker.js"] = edge
    metadata = {"schema": 1, "application": "cyberradar", "environment": "staging",
                "host": HOST, "source_sha": sha, "source_artifact_digest": digest,
                "authentication": AUTH,
                "files": {n: {"bytes": len(b), "sha256": hashlib.sha256(b).hexdigest()}
                          for n, b in sorted(files.items())}}
    files["release.json"] = (json.dumps(metadata, sort_keys=True, separators=(",", ":")) + "\n").encode()
    return files, metadata

def verify_files(root, expected):
    root = Path(root)
    source.require(root.is_dir() and not root.is_symlink(), "Invalid release directory")
    actual = set()
    allowed_dirs = {str(Path(n).parent) for n in expected} - {"."}
    for p in root.rglob("*"):
        name = p.relative_to(root).as_posix()
        source.require(not p.is_symlink(), "Symlink in candidate")
        if p.is_dir():
            source.require(name in allowed_dirs, "Unexpected directory")
        else:
            source.require(p.is_file() and name in expected, "Unexpected release file")
            source.require(p.stat().st_size == len(expected[name]) and p.read_bytes() == expected[name],
                           "Release bytes differ from verified source or trusted edge")
            actual.add(name)
    source.require(actual == set(expected), "Missing release files")

def prepare(archive, sha, digest, dest):
    expected, metadata = payload(archive, sha, digest)
    dest = Path(dest)
    dest.mkdir(exist_ok=False)
    try:
        for name, data in expected.items():
            path = dest / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as output:
                output.write(data)
        verify_files(dest, expected)
    except Exception:
        shutil.rmtree(dest)
        raise
    return metadata

def verify(archive, sha, digest, dest):
    expected, metadata = payload(archive, sha, digest)
    verify_files(dest, expected)
    return metadata

if __name__ == "__main__":
    try:
        source.require(len(sys.argv) == 6 and sys.argv[1] in ("prepare", "verify"),
                       "Usage: radar_release_package.py prepare|verify ZIP SHA sha256:DIGEST DIR")
        action = prepare if sys.argv[1] == "prepare" else verify
        result = action(*sys.argv[2:])
        print(json.dumps({"source_sha": result["source_sha"], "host": HOST,
                          "files": len(result["files"]), "deployed": False}))
    except (source.AdmissionError, OSError) as exc:
        print("RADAR_PACKAGE_BLOCKED " + str(exc), file=sys.stderr)
        raise SystemExit(1)
