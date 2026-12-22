#!/usr/bin/env python3
"""Build a sealed, staging-only portal candidate offline. No provider access."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import sys

from portal_release import assemble
from project_identity_worker import render_portal

ROOT = Path(__file__).resolve().parents[1]
ASSET = re.compile(r"assets/[A-Za-z0-9][A-Za-z0-9_.-]*\.(?:js|css|svg|png|webp|jpg|jpeg|woff2|ico)\Z")
MAX_FILE = 25 * 1024 * 1024
MAX_TOTAL = 50 * 1024 * 1024
AUTHENTICATION = {"provider": "shadowops-id", "audience": "universe-portal", "required": True}

class ProtectedPortalError(ValueError):
    pass


def trusted_worker():
    reviewed = (ROOT / "edge/portal-identity-gate.mjs").read_bytes()
    if reviewed != render_portal():
        raise ProtectedPortalError("Portal Worker differs from the reviewed template")
    return reviewed


def _read(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE:
        raise ProtectedPortalError("Unexpected portal file")
    with path.open("rb") as stream:
        data = stream.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ProtectedPortalError("Portal file exceeds budget")
    return data


def _snapshot(root, sha, *, protected):
    if root.is_symlink() or not root.is_dir():
        raise ProtectedPortalError("Portal build directory missing or linked")
    if any(path.is_symlink() for path in root.rglob("*")):
        raise ProtectedPortalError("Linked portal path")
    base = assemble(root, sha)
    allowed_art = {path.lstrip("/") for path in base["glb_assets"]}
    allowed = {"index.html", "release.json", "_headers"} | allowed_art
    if protected:
        allowed.add("_worker.js")
    files = {}
    total = 0
    for path in root.rglob("*"):
        if path.is_dir():
            continue
        name = path.relative_to(root).as_posix()
        if name not in allowed and not ASSET.fullmatch(name):
            # In particular, never accept a source Worker, route exclusion,
            # redirect rule, or unreviewed alternate static entrypoint.
            raise ProtectedPortalError("Unexpected portal build path")
        data = _read(path)
        total += len(data)
        if total > MAX_TOTAL or len(files) >= 300:
            raise ProtectedPortalError("Portal build exceeds budget")
        files[name] = data
    if not {"index.html", "release.json", "_headers"} <= files.keys():
        raise ProtectedPortalError("Portal release files missing")
    if not any(path.startswith("assets/") and path.endswith(".js") for path in files):
        raise ProtectedPortalError("Portal release lacks JS runtime")
    if files["_headers"] != b"/release.json\n  Cache-Control: no-store, max-age=0\n":
        raise ProtectedPortalError("Unexpected portal headers")
    for path, digest in base["glb_assets"].items():
        if hashlib.sha256(files[path.lstrip("/")]).hexdigest() != digest:
            raise ProtectedPortalError("Portal GLB changed during packaging")
    return base, files


def _manifest(base, files):
    return {**base, "authentication": AUTHENTICATION,
            "files": {name: hashlib.sha256(data).hexdigest()
                      for name, data in sorted(files.items()) if name != "release.json"}}


def prepare(source, sha, destination):
    base, files = _snapshot(source, sha, protected=False)
    if json.loads(files["release.json"]) != base:
        raise ProtectedPortalError("Source receipt differs from exact staged build")
    if destination.exists() or destination.is_symlink():
        raise ProtectedPortalError("Refuse to reuse a release directory")
    # The edge is reviewed source code, not a provisioned credential.
    # Keep it separate from source input bytes and materialize it only from
    # the committed file. Never serialize or read any runtime secret binding.
    result = _manifest(base, {**files, "_worker.js": trusted_worker()})
    destination.mkdir(parents=True, exist_ok=False)
    for name, data in files.items():
        if name == "release.json":
            continue
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    shutil.copyfile(ROOT / "edge/portal-identity-gate.mjs", destination / "_worker.js")
    (destination / "release.json").write_text(json.dumps(result, sort_keys=True) + "\n",
                                              encoding="utf-8")
    return verify(destination, sha)


def verify(root, sha):
    base, files = _snapshot(root, sha, protected=True)
    if files.get("_worker.js") != trusted_worker():
        raise ProtectedPortalError("Portal Worker bytes differ from reviewed edge")
    expected = _manifest(base, files)
    if json.loads(files["release.json"]) != expected:
        raise ProtectedPortalError("Protected portal manifest differs from exact bytes")
    return expected


def main(args):
    try:
        if len(args) == 4 and args[0] == "prepare":
            prepare(Path(args[1]), args[2], Path(args[3]))
        elif len(args) == 3 and args[0] == "verify":
            verify(Path(args[1]), args[2])
        else:
            return 64
    except (OSError, ValueError):
        print("PORTAL_PROTECTED_CANDIDATE_BLOCKED", file=sys.stderr)
        return 1
    print("PORTAL_PROTECTED_CANDIDATE_VERIFIED sha=" + args[2])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
