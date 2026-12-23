#!/usr/bin/env python3
"""Assemble immutable, Identity-protected Tactical Pages bytes from admitted CI ZIP.

No rebuild, no external asset or worker from Tactical, and no Cloudflare writes.
"""
from __future__ import annotations

from pathlib import Path
import re
import sys

import project_identity_worker as workers
import project_release_manifest as manifests
import project_protected_web_package as protected
import tactical_source_admission as source

ROOT = Path(__file__).resolve().parents[1]
EDGE = ROOT / "edge" / "tactical-identity-gate.mjs"
AUTH = {"provider": "shadowops-id", "audience": "tactical", "required": True}
HEX = re.compile(r"[a-f0-9]{40}\Z")
MAX_BYTES = protected.MAX_BYTES

class PackageError(ValueError):
    pass

digest = manifests.digest

def trusted_worker() -> bytes:
    try:
        edge = workers.render_registered("tactical-shadowops")
    except (OSError, ValueError):
        raise PackageError("Cannot render registered Tactical Worker") from None
    # Migration fence: the compiler must produce the exact reviewed standalone
    # bytes. No fallback to stale Worker and no implicit edge refresh.
    if edge != EDGE.read_bytes():
        raise PackageError("Generated Tactical Worker differs from reviewed reference")
    if len(edge) > 500_000 or b"SHADOWOPS_TACTICAL_SERVICE_CREDENTIAL" not in edge:
        raise PackageError("Expected audited Tactical edge binding missing")
    if b"if(url.hostname!==HOST)" not in edge:
        raise PackageError("Pages aliases must be blocked by the trusted Worker")
    return edge


def prepare(zip_path: Path, zip_digest: str, sha: str, dest: Path) -> dict:
    return protected.prepare(zip_path, zip_digest, sha, dest,
                             application="tactical-shadowops", authentication=AUTH,
                             load_archive=source.load_verified_archive,
                             trusted_worker=trusted_worker, error=PackageError)


def verify(root: Path, sha: str, zip_digest: str) -> dict:
    return protected.verify(root, sha, zip_digest,
                            application="tactical-shadowops", authentication=AUTH,
                            trusted_worker=trusted_worker, error=PackageError)


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 6 and argv[1] == "prepare":
            result = prepare(Path(argv[2]), argv[3], argv[4], Path(argv[5]))
            print("TACTICAL_RELEASE_PREPARED sha=" + result["source_sha"] +
                  " artifact_digest=" + result["source_artifact_digest"] +
                  " files=" + str(len(result["files"])))
        elif len(argv) == 5 and argv[1] == "verify":
            result = verify(Path(argv[2]), argv[3], argv[4])
            print("TACTICAL_RELEASE_VERIFIED sha=" + result["source_sha"] +
                  " files=" + str(len(result["files"])))
        else:
            raise PackageError("Usage: prepare ZIP digest SHA OUTPUT | verify FOLDER SHA digest")
        return 0
    except (OSError, PackageError) as exc:
        print("TACTICAL_RELEASE_BLOCKED " + str(exc), file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
