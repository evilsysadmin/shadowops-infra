#!/usr/bin/env python3
"""Offline release candidate for private-r2-godot-v1 projects.

Turns an admitted Godot Web export ZIP into an immutable runtime tree and a
deterministic release.json for the project's private bucket. No GitHub or
Cloudflare calls, no upload, no pointer: publishAuthorized is always false.
The content ID uses the same algorithm as Pawn Action's package.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import zipfile

import project_onboarding as onboarding
import project_private_r2 as private_r2
import project_release_admission as admission

PAGES_FILE_LIMIT = 25 * 1024 * 1024
MAX_FILE = 64 * 1024 * 1024
MAX_BYTES = 128 * 1024 * 1024
# Exactly what a single-thread Godot 4 Web export can contain; the private
# delivery Worker will serve this same closed list and nothing else.
CONTENT_TYPES = {
    "index.html": "text/html; charset=utf-8",
    "index.js": "text/javascript; charset=utf-8",
    "index.wasm": "application/wasm",
    "index.pck": "application/octet-stream",
    "index.png": "image/png",
    "index.icon.png": "image/png",
    "index.apple-touch-icon.png": "image/png",
    "index.audio.worklet.js": "text/javascript; charset=utf-8",
    "index.audio.position.worklet.js": "text/javascript; charset=utf-8",
}
REQUIRED = frozenset({"index.html", "index.js", "index.wasm", "index.pck"})


class PackageError(ValueError):
    pass


def context(project, root=onboarding.ROOT):
    item = onboarding.catalog(root).get(project)
    if item is None or item.get("release", {}).get("profile") != private_r2.PROFILE:
        raise PackageError("No private-r2-godot-v1 staging project")
    return {"project": project, "policy": onboarding.release_policy(project, root),
            "bucket": private_r2.target(project, root)["bucket"],
            "hostname": item["frontend"]["hostname"]}


def load_archive(path, digest, max_zip):
    """Digest-verified bytes, then every entry checked before anything is read out."""
    try:
        data = admission.verified_archive_bytes(Path(path), digest, max_zip)
    except admission.AdmissionError as exc:
        raise PackageError(str(exc)) from None
    contents = {}
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if not len(REQUIRED) <= len(infos) <= len(CONTENT_TYPES):
                raise PackageError("Godot Web archive file count outside the profile")
            for info in infos:
                name = info.filename
                mode = stat.S_IFMT(info.external_attr >> 16)
                if (info.is_dir() or info.flag_bits & 1 or mode not in (0, stat.S_IFREG)
                        or info.orig_filename != name or name not in CONTENT_TYPES
                        or name in contents or not 0 < info.file_size <= MAX_FILE):
                    raise PackageError("Unexpected, unsafe or duplicate Godot Web entry")
                total += info.file_size
                if total > MAX_BYTES:
                    raise PackageError("Expanded Godot Web archive over budget")
                contents[name] = b""
            if archive.testzip() is not None:
                raise PackageError("Godot Web archive CRC mismatch")
            for info in infos:
                contents[info.filename] = archive.read(info)
    except (OSError, RuntimeError, zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError):
        raise PackageError("Unreadable Godot Web archive") from None
    if not REQUIRED <= set(contents):
        raise PackageError("Missing Godot HTML, JS, WASM or PCK")
    return contents


def manifest(ctx, contents, source_sha, artifact):
    if not admission.SHA.fullmatch(source_sha or ""):
        raise PackageError("Exact 40-hex source SHA required")
    if (not isinstance(artifact, dict)
            or set(artifact) != {"runId", "artifactId", "digest", "name"}
            or any(type(artifact[k]) is not int or artifact[k] <= 0 for k in ("runId", "artifactId"))
            or not isinstance(artifact["digest"], str)
            or not admission.DIGEST.fullmatch(artifact["digest"])
            or artifact["name"] != ctx["policy"].artifact_prefix + source_sha):
        raise PackageError("Admitted source artifact receipt required")
    digest = hashlib.sha256()
    hashes = {}
    for name, data in sorted(contents.items()):
        if name not in CONTENT_TYPES or not data:
            raise PackageError("Unexpected or empty runtime file")
        hashes[name] = hashlib.sha256(data).hexdigest()
        digest.update(name.encode("utf-8") + b"\0" + hashes[name].encode("ascii")
                      + b"\0" + str(len(data)).encode("ascii") + b"\n")
    release = digest.hexdigest()[:16]
    return {
        "schema": 1,
        "application": ctx["project"],
        "environment": "staging",
        "profile": private_r2.PROFILE,
        "bucket": ctx["bucket"],
        "hostname": ctx["hostname"],
        "sourceSha": source_sha,
        "sourceArtifact": dict(artifact),
        "release": release,
        "sha256": digest.hexdigest(),
        "publishAuthorized": False,
        "pagesUnsafe": sorted(n for n, d in contents.items() if len(d) > PAGES_FILE_LIMIT),
        "files": {name: {"key": "releases/" + release + "/" + name, "sha256": hashes[name],
                         "bytes": len(contents[name]), "contentType": CONTENT_TYPES[name]}
                  for name in sorted(contents)},
    }


def _render(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def prepare(project, zip_path, source_sha, artifact, destination, *, root=onboarding.ROOT):
    ctx = context(project, root)
    contents = load_archive(zip_path, artifact.get("digest") if isinstance(artifact, dict) else None,
                            ctx["policy"].max_zip)
    value = manifest(ctx, contents, source_sha, artifact)
    destination = Path(destination).absolute()
    if destination.exists() or destination.is_symlink() or not destination.parent.is_dir():
        raise PackageError("New output directory with an existing parent required")
    with tempfile.TemporaryDirectory(prefix=".private-r2-candidate-", dir=destination.parent) as tmp:
        staged = Path(tmp) / "candidate"
        runtime = staged / "runtime"
        runtime.mkdir(parents=True)
        for name, data in contents.items():
            (runtime / name).write_bytes(data)
        (staged / "release.json").write_bytes(_render(value))
        validate(project, staged, source_sha, root=root)
        if destination.exists() or destination.is_symlink():
            raise PackageError("Output directory was created concurrently")
        os.rename(staged, destination)
    return value


def validate(project, destination, source_sha, *, root=onboarding.ROOT):
    """Recompute the manifest from the bytes on disk; nothing else may be present."""
    ctx = context(project, root)
    destination = Path(destination)
    runtime = destination / "runtime"
    try:
        if (destination.is_symlink() or runtime.is_symlink() or not runtime.is_dir()
                or {p.name for p in destination.iterdir()} != {"runtime", "release.json"}):
            raise PackageError("Unexpected candidate layout")
        value = json.loads((destination / "release.json").read_bytes())
        entries = list(runtime.iterdir())
        if any(p.is_symlink() or not p.is_file() for p in entries):
            raise PackageError("Unexpected candidate runtime entry")
        contents = {p.name: p.read_bytes() for p in entries}
    except (OSError, ValueError, UnicodeError):
        raise PackageError("Candidate unreadable") from None
    if not isinstance(value, dict) or not REQUIRED <= set(contents):
        raise PackageError("Candidate manifest or runtime incomplete")
    if value != manifest(ctx, contents, source_sha, value.get("sourceArtifact")):
        raise PackageError("Candidate bytes, keys or receipt differ from the manifest")
    return value


def main(argv=None):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="action", required=True)
    cmd = sub.add_parser("prepare")
    cmd.add_argument("project")
    cmd.add_argument("--zip", type=Path, required=True)
    cmd.add_argument("--source-sha", required=True)
    cmd.add_argument("--run-id", type=int, required=True)
    cmd.add_argument("--artifact-id", type=int, required=True)
    cmd.add_argument("--digest", required=True)
    cmd.add_argument("--out", type=Path, required=True)
    check = sub.add_parser("validate")
    check.add_argument("project")
    check.add_argument("--out", type=Path, required=True)
    check.add_argument("--source-sha", required=True)
    args = parser.parse_args(argv)
    try:
        if args.action == "prepare":
            ctx = context(args.project)
            artifact = {"runId": args.run_id, "artifactId": args.artifact_id, "digest": args.digest,
                        "name": ctx["policy"].artifact_prefix + args.source_sha}
            value = prepare(args.project, args.zip, args.source_sha, artifact, args.out)
        else:
            value = validate(args.project, args.out, args.source_sha)
    except (PackageError, onboarding.OnboardingError, private_r2.BucketError) as exc:
        print("PRIVATE_R2_CANDIDATE_BLOCKED: " + str(exc), file=sys.stderr)
        return 1
    print("PRIVATE_R2_CANDIDATE_VERIFIED " + json.dumps(
        {"release": value["release"], "sourceSha": value["sourceSha"], "bucket": value["bucket"],
         "files": len(value["files"]), "pagesUnsafe": value["pagesUnsafe"],
         "publishAuthorized": False}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
