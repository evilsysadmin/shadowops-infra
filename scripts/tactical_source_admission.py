#!/usr/bin/env python3
"""Exact-source admissibility for Tactical staging. Read-only, no Pages deploy."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile

import project_release_admission as shared

SOURCE = "evilsysadmin/tactical-shadowops"
WORKFLOW = "ci.yml"
JOB = "validate"
REQUIRED_STEPS = {
    "Test simulation",
    "Build",
    "Verify protected staging distribution contract",
    "Browser smoke",
    "Record source revision",
    "Upload validated staging candidate",
}
ARTIFACT = "tactical-staging-"
SHA = re.compile(r"[a-f0-9]{40}\Z")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
MAX_ZIP = 30 * 1024 * 1024
MAX_UNPACKED = 50 * 1024 * 1024


AdmissionError = shared.AdmissionError


class GithubReader:
    def __init__(self, token: str):
        if not token:
            raise AdmissionError("GH_TOKEN required for source evidence")
        self.token = token

    def get(self, path: str):
        if not path.startswith("/repos/" + SOURCE + "/") or ".." in path or "://" in path:
            raise AdmissionError("GitHub source path outside allowlist")
        request = urllib.request.Request(
            "https://api.github.com" + path,
            headers={"Authorization": "Bearer " + self.token,
                     "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28"},
        )
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                if response.status != 200:
                    raise AdmissionError("Source API non-200")
                raw = response.read(2_000_001)
                if len(raw) > 2_000_000:
                    raise AdmissionError("Source API response too large")
                result = json.loads(raw)
                if not isinstance(result, dict):
                    raise AdmissionError("Source API response invalid")
                return result
        except (urllib.error.URLError, ValueError, UnicodeError) as exc:
            raise AdmissionError("Source CI evidence unavailable: " + type(exc).__name__) from None


POLICY = shared.ReleasePolicy(SOURCE, WORKFLOW, ((JOB, frozenset(REQUIRED_STEPS)),),
                              ARTIFACT, MAX_ZIP, require_head_repository=False,
                              require_artifact_run=False)


def current_sha(reader) -> str:
    return shared.current_sha(reader, POLICY)


def admit(reader, expected_sha: str) -> dict:
    proof = shared.admit(reader, expected_sha, POLICY)
    proof.pop("artifact_name")
    return proof


def verify_archive(path: Path, digest: str) -> dict:
    if not DIGEST.fullmatch(digest):
        raise AdmissionError("Artifact SHA256 receipt required")
    if not path.is_file() or path.stat().st_size > MAX_ZIP:
        raise AdmissionError("Source artifact missing or oversized")
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest.removeprefix("sha256:"):
        raise AdmissionError("Source artifact ZIP digest mismatch")
    names = set()
    total = 0
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            if not 2 <= len(infos) <= 300:
                raise AdmissionError("Unexpected Tactical distribution entry count")
            for item in infos:
                p = PurePosixPath(item.filename)
                if (item.is_dir() or p.is_absolute() or ".." in p.parts or
                        "\\" in item.filename or ":" in item.filename or
                        stat.S_ISLNK(item.external_attr >> 16) or
                        item.file_size > 25 * 1024 * 1024):
                    raise AdmissionError("Unsafe Tactical distribution entry")
                name = p.as_posix()
                if name in names or not (
                    name in {"index.html", "release.json"}
                    or (len(p.parts) == 2 and p.parts[0] == "assets"
                        and p.suffix in {".js", ".css", ".svg", ".png", ".woff2", ".webp", ".jpg", ".jpeg", ".wasm", ".ico"})
                    or (2 <= len(p.parts) <= 6 and p.parts[0] == "art"
                        and all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", part) for part in p.parts[1:])
                        and p.suffix in {".png", ".webp", ".jpg", ".jpeg"})
                    or (len(p.parts) == 3 and p.parts[:2] == ("audio", "sfx")
                        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", p.name)
                        and p.suffix in {".wav", ".mp3"})
                    or name == "audio/sfx/SOURCES.md"
                ):
                    raise AdmissionError("Unexpected file in source distribution")
                names.add(name)
                total += item.file_size
                if total > MAX_UNPACKED:
                    raise AdmissionError("Expanded Tactical distribution over budget")
            if not {"index.html", "release.json"} <= names or not any(
                n.startswith("assets/") and n.endswith(".js") for n in names
            ):
                raise AdmissionError("Tactical distribution missing HTML or runtime JS")
            if archive.testzip() is not None:
                raise AdmissionError("Source artifact CRC mismatch")
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile):
        raise AdmissionError("Unreadable source distribution ZIP") from None
    return {"files": len(names), "unpacked_bytes": total}


def main():
    try:
        if len(sys.argv) == 2 and sys.argv[1] == "check-current":
            reader = GithubReader(os.environ.get("GH_TOKEN", ""))
            proof = admit(reader, current_sha(reader))
            print("TACTICAL_SOURCE_ADMITTED " + " ".join(f"{k}={v}" for k, v in proof.items()))
        elif len(sys.argv) == 3 and sys.argv[1] == "check":
            proof = admit(GithubReader(os.environ.get("GH_TOKEN", "")), sys.argv[2])
            print("TACTICAL_SOURCE_ADMITTED " + " ".join(f"{k}={v}" for k, v in proof.items()))
        elif len(sys.argv) == 4 and sys.argv[1] == "verify-archive":
            proof = verify_archive(Path(sys.argv[2]), sys.argv[3])
            print("TACTICAL_DIST_ARCHIVE_VERIFIED " + " ".join(f"{k}={v}" for k, v in proof.items()))
        else:
            raise AdmissionError("Usage: check-current | check SHA | verify-archive ZIP sha256:DIGEST")
        return 0
    except AdmissionError as exc:
        print("TACTICAL_SOURCE_BLOCKED " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
