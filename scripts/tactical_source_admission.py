#!/usr/bin/env python3
"""Exact-source admissibility for Tactical staging. Read-only, no Pages deploy."""
from __future__ import annotations

import io
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import zipfile

import project_release_admission as shared
import project_player_release_notes as player_notes

SOURCE = "evilsysadmin/tactical-shadowops"
WORKFLOW = "ci.yml"
JOB = "validate"
REQUIRED_STEPS = set(shared.PROTECTED_WEB_STEPS)
ARTIFACT = "tactical-staging-"
SHA = shared.SHA
DIGEST = shared.DIGEST
MAX_ZIP = 30 * 1024 * 1024
MAX_UNPACKED = 50 * 1024 * 1024


AdmissionError = shared.AdmissionError


class GithubReader(shared.GithubEvidenceReader):
    """Compatibility entry point using the shared bounded GET transport."""
    def __init__(self, token: str):
        super().__init__(POLICY, token, private=True)


POLICY = shared.ReleasePolicy(SOURCE, WORKFLOW, shared.TACTICAL_SHARDED_JOBS,
                              ARTIFACT, MAX_ZIP, require_head_repository=False,
                              require_artifact_run=False, legacy_jobs=shared.TACTICAL_LEGACY_JOBS,
                              transition_jobs=(shared.TACTICAL_THREE_SHARD_JOBS,))


def current_sha(reader) -> str:
    return shared.current_sha(reader, POLICY)


def admit(reader, expected_sha: str) -> dict:
    proof = shared.admit(reader, expected_sha, POLICY)
    proof.pop("artifact_name")
    return proof


def load_verified_archive(path: Path, digest: str) -> tuple[dict, bytes]:
    """Return the receipt and exact validated ZIP snapshot for packaging."""
    data = shared.verified_archive_bytes(path, digest, MAX_ZIP)
    names = set()
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if not 2 <= len(infos) <= 300:
                raise AdmissionError("Unexpected Tactical distribution entry count")
            for item in infos:
                p = PurePosixPath(item.filename)
                if (item.is_dir() or item.flag_bits & 1 or p.is_absolute() or ".." in p.parts or
                        "\\" in item.filename or ":" in item.filename or
                        stat.S_ISLNK(item.external_attr >> 16) or
                        item.file_size > 25 * 1024 * 1024):
                    raise AdmissionError("Unsafe Tactical distribution entry")
                name = p.as_posix()
                if name in names or not (
                    name in {"index.html", "release.json", player_notes.PATH}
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
                if name == player_notes.PATH and item.file_size > player_notes.MAX_BYTES:
                    raise AdmissionError("Player release notes exceed budget")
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
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError):
        raise AdmissionError("Unreadable source distribution ZIP") from None
    return {"files": len(names), "unpacked_bytes": total}, data


def verify_archive(path: Path, digest: str) -> dict:
    receipt, _ = load_verified_archive(path, digest)
    return receipt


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
