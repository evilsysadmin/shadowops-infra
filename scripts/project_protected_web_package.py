"""Shared protected-web-v1 packaging, with trusted Infra-owned Worker.

Callers supply the archive policy and reviewed Worker, never an untrusted
source Worker. Packaging does not grant publication or Identity activation.
"""
import io
import json
from pathlib import Path, PurePosixPath
import zipfile

import project_release_admission as admission
import project_release_manifest as manifests
import project_player_release_notes as player_notes

MAX_FILE = 25 * 1024 * 1024
MAX_BYTES = 50 * 1024 * 1024


def _safe_name(name):
    if not isinstance(name, str) or not name:
        return False
    path = PurePosixPath(name)
    return (not path.is_absolute() and ".." not in path.parts
            and path.as_posix() == name and name != "."
            and "\\" not in name and ":" not in name)


def prepare(zip_path, zip_digest, sha, dest, *, application, authentication,
            load_archive, trusted_worker, error):
    if not isinstance(sha, str) or not admission.SHA.fullmatch(sha):
        raise error("Full immutable source SHA required")
    try:
        _, snapshot = load_archive(zip_path, zip_digest)
    except admission.AdmissionError as exc:
        raise error("Unverified source artifact: " + str(exc)) from None
    with zipfile.ZipFile(io.BytesIO(snapshot)) as candidate:
        try:
            receipt = json.loads(candidate.read("release.json"))
        except (ValueError, KeyError):
            raise error("Missing or invalid source revision receipt") from None
        if receipt != {"source_sha": sha}:
            raise error("Source artifact revision differs from admitted SHA")
        # Guard the extraction boundary independently of the caller's archive policy.
        names = [item.filename for item in candidate.infolist()]
        if (len(names) != len(set(names)) or "_worker.js" in names
                or any(not _safe_name(name) for name in names)):
            raise error("Unsafe protected-web source path")
        if player_notes.PATH in names:
            try:
                info = candidate.getinfo(player_notes.PATH)
                if info.file_size > player_notes.MAX_BYTES:
                    raise ValueError()
                player_notes.validate(candidate.read(info), sha)
            except (ValueError, KeyError):
                raise error("Invalid player release notes") from None
        if dest.exists() or dest.is_symlink():
            raise error("Output directory already exists; cannot reuse stale release")
        edge = trusted_worker()
        if not isinstance(edge, bytes) or not 0 < len(edge) <= 500_000:
            raise error("Invalid reviewed Worker bytes")
        manifest = {}
        dest.mkdir(parents=True, exist_ok=False)
        for item in candidate.infolist():
            if item.filename == "release.json":
                continue
            file = dest / item.filename
            file.parent.mkdir(parents=True, exist_ok=True)
            data = candidate.read(item)
            file.write_bytes(data)
            manifest[item.filename] = manifests.file_receipt(data)
    (dest / "_worker.js").write_bytes(edge)
    manifest["_worker.js"] = manifests.file_receipt(edge)
    metadata = manifests.metadata(application=application, environment="staging",
                                  source_sha=sha, source_digest=zip_digest,
                                  authentication=authentication, files=manifest)
    manifests.write_manifest(dest / "release.json", metadata)
    verify(dest, sha, zip_digest, application=application, authentication=authentication,
           trusted_worker=trusted_worker, error=error)
    return metadata


def verify(root, sha, zip_digest, *, application, authentication, trusted_worker, error):
    if (not isinstance(sha, str) or not admission.SHA.fullmatch(sha)
            or not isinstance(zip_digest, str) or not admission.DIGEST.fullmatch(zip_digest)):
        raise error("Invalid pinned source digest or SHA")
    if root.is_symlink() or not root.is_dir():
        raise error("Release directory missing or linked")
    value = manifests.read_manifest(root / "release.json", error=error)
    expected = manifests.verify_identity(value, application=application, environment="staging",
                                         source_sha=sha, source_digest=zip_digest,
                                         authentication=authentication, error=error)
    if len(expected) < 3 or "release.json" in expected:
        raise error("Release manifest lacks runtime/worker entries")
    actual = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
    if actual != set(expected) | {"release.json"} or any(p.is_symlink() for p in root.rglob("*")):
        raise error("Unexpected or missing release files")
    if "_worker.js" not in expected or "index.html" not in expected or not any(
            name.startswith("assets/") and name.endswith(".js") for name in expected):
        raise error("Missing audited Worker or Vite runtime")
    total = 0
    for name, row in expected.items():
        if not _safe_name(name) or not isinstance(row, dict):
            raise error("Invalid manifest path")
        path = root / Path(name)
        if path.stat().st_size > MAX_FILE:
            raise error("Release bytes differ from manifest")
        with path.open("rb") as stream:
            data = stream.read(MAX_FILE + 1)
        total += len(data)
        if not manifests.matches_file(row, data) or len(data) > MAX_FILE:
            raise error("Release bytes differ from manifest")
        if name == player_notes.PATH:
            try:
                player_notes.validate(data, sha)
            except ValueError:
                raise error("Invalid player release notes") from None
        if total > MAX_BYTES:
            raise error("Release total exceeds budget")
    if expected["_worker.js"]["sha256"] != manifests.digest(trusted_worker()):
        raise error("Worker differs from reviewed Infra source")
    return value
