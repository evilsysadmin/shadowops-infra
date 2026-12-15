"""Offline package adapter for registered protected-web-v1 staging projects.

The descriptor identifies an application; an independently admitted source
receipt is still required by any future publisher. This module never deploys.
"""
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile
import zipfile

import project_identity_worker as workers
import project_onboarding as onboarding
import project_protected_web_package as package
import project_release_admission as admission

ROOT = onboarding.ROOT
PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
ASSET_SUFFIXES = frozenset({".js", ".css", ".svg", ".png", ".woff2", ".webp",
                            ".jpg", ".jpeg", ".wasm", ".ico"})
ART_SUFFIXES = frozenset({".png", ".webp", ".jpg", ".jpeg"})


class PackageError(ValueError):
    pass


def allowed_source(name):
    if not package._safe_name(name):
        return False
    p = PurePosixPath(name)
    if name in ("index.html", "release.json", "audio/sfx/SOURCES.md"):
        return True
    if not all(PART.fullmatch(part) for part in p.parts):
        return False
    return ((len(p.parts) == 2 and p.parts[0] == "assets" and p.suffix in ASSET_SUFFIXES)
            or (2 <= len(p.parts) <= 6 and p.parts[0] == "art" and p.suffix in ART_SUFFIXES)
            or (len(p.parts) == 3 and p.parts[:2] == ("audio", "sfx")
                and p.suffix in (".wav", ".mp3")))


def load_archive(path, digest, max_zip):
    data = admission.verified_archive_bytes(path, digest, max_zip)
    names = set()
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if not 3 <= len(infos) <= 300:
                raise admission.AdmissionError("Invalid protected-web entry count")
            for item in infos:
                name = item.filename
                mode = stat.S_IFMT(item.external_attr >> 16)
                if (item.is_dir() or item.flag_bits & 1 or mode not in (0, stat.S_IFREG)
                        or item.orig_filename != name or not allowed_source(name)
                        or name in names or item.file_size > package.MAX_FILE):
                    raise admission.AdmissionError("Unsafe protected-web source entry")
                names.add(name)
                total += item.file_size
                if total > package.MAX_BYTES:
                    raise admission.AdmissionError("Expanded protected-web archive over budget")
            if not {"index.html", "release.json"} <= names or not any(
                    n.startswith("assets/") and n.endswith(".js") for n in names):
                raise admission.AdmissionError("Missing protected-web runtime or revision receipt")
            if archive.testzip() is not None:
                raise admission.AdmissionError("Source archive CRC mismatch")
    except (OSError, RuntimeError, zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError):
        raise admission.AdmissionError("Unreadable protected-web archive") from None
    return {"files": len(names), "unpacked_bytes": total}, data


def _context(project, root):
    descriptor = onboarding.catalog(root).get(project)
    if descriptor is None or descriptor.get("release", {}).get("profile") != "protected-web-v1":
        raise PackageError("No registered protected-web staging project")
    # Tactical remains on its byte-parity migration fence until explicitly moved.
    if project == "tactical-shadowops":
        raise PackageError("Use the existing Tactical package adapter")
    policy = onboarding.release_policy(project, root)
    authentication = {"provider": "shadowops-id",
                      "audience": descriptor["identity"]["audience"], "required": True}
    return policy, authentication


def prepare(project, zip_path, digest, sha, dest, *, root=ROOT):
    policy, auth = _context(project, root)
    return package.prepare(zip_path, digest, sha, dest, application=project,
                           authentication=auth, error=PackageError,
                           load_archive=lambda path, value: load_archive(path, value, policy.max_zip),
                           trusted_worker=lambda: workers.render_registered(project, root=root))


def verify(project, bundle, sha, digest, *, root=ROOT):
    _, auth = _context(project, root)
    value = package.verify(bundle, sha, digest, application=project,
                           authentication=auth, error=PackageError,
                           trusted_worker=lambda: workers.render_registered(project, root=root))
    files = set(value["files"])
    if len(files) > 300 or any(name != "_worker.js" and not allowed_source(name)
                               for name in files):
        raise PackageError("Release contains unexpected profile files")
    return value


def download_artifact(policy, proof, archive, *, token, directory, runner=subprocess.run):
    """Reuse the existing GitHub CLI download route, with a hard file-size cap."""
    artifact = proof.get("artifact_id")
    if type(artifact) is not int or artifact <= 0 or not token:
        raise PackageError("Admitted artifact and source read credential required")
    route = "repos/" + policy.repository + "/actions/artifacts/" + str(artifact) + "/zip"
    env = {"PATH": "/usr/bin:/bin", "HOME": str(directory),
           "GH_CONFIG_DIR": str(directory), "GH_HOST": "github.com",
           "GH_TOKEN": token, "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1"}
    try:
        with archive.open("xb") as stream:
            result = runner(["/usr/bin/prlimit", "--fsize=" + str(policy.max_zip),
                             "--", "/usr/bin/gh", "api", "--hostname", "github.com", route],
                            stdout=stream, stderr=subprocess.DEVNULL, env=env, timeout=120)
        if result.returncode:
            raise PackageError("Source artifact download blocked")
    except (OSError, subprocess.SubprocessError):
        raise PackageError("Source artifact download blocked") from None


def prepare_admitted(project, sha, dest, *, private_token="", public_token="", root=ROOT,
                     reader_factory=admission.GithubEvidenceReader, download=download_artifact):
    """Admit, download and verify exact main; keep source bytes local to the job."""
    policy, _ = _context(project, root)
    _, private = onboarding.release_registration(project, root)
    token = private_token if private else public_token
    if not token:
        raise PackageError("Required source read credential unavailable")
    if dest.exists() or dest.is_symlink() or not dest.parent.is_dir():
        raise PackageError("New local output directory required")
    reader = reader_factory(policy, token, private=private)
    proof = admission.admit(reader, sha, policy)
    # Temporary directory is private, cleaned on every exit. A failed digest,
    # package or lineage check cannot leave a publishable output directory.
    with tempfile.TemporaryDirectory(prefix="registered-candidate-", dir=dest.parent) as tmp:
        directory = Path(tmp)
        archive = directory / "source.zip"
        bundle = directory / "bundle"
        download(policy, proof, archive, token=token, directory=directory)
        prepared = prepare(project, archive, proof["artifact_digest"], sha, bundle, root=root)
        if verify(project, bundle, sha, proof["artifact_digest"], root=root) != prepared:
            raise PackageError("Prepared package receipt differs")
        if admission.current_sha(reader, policy) != sha:
            raise admission.SourceSuperseded("Source main advanced during package preparation")
        if dest.exists() or dest.is_symlink():
            raise PackageError("Output directory appeared during preparation")
        bundle.rename(dest)
    return {"project": project, "source_sha": sha,
            "source_artifact_digest": proof["artifact_digest"], "source_run_id": proof["run_id"],
            "source_artifact_id": proof["artifact_id"], "archive": "verified",
            "publication_authorized": False, "deployment": "not-executed"}


def main(argv):
    try:
        if len(argv) == 4 and argv[0] == "prepare-admitted":
            _, project, sha, dest = argv
            print(json.dumps(prepare_admitted(
                project, sha, Path(dest),
                private_token=os.environ.get("PRIVATE_SOURCE_TOKEN", ""),
                public_token=os.environ.get("PUBLIC_SOURCE_TOKEN", "")), sort_keys=True))
            return 0
        if len(argv) == 6 and argv[0] == "prepare":
            _, project, archive, digest, sha, dest = argv
            value = prepare(project, Path(archive), digest, sha, Path(dest))
        elif len(argv) == 5 and argv[0] == "verify":
            _, project, bundle, sha, digest = argv
            value = verify(project, Path(bundle), sha, digest)
        else:
            print("Usage: prepare-admitted PROJECT SHA DEST | prepare PROJECT ZIP DIGEST SHA DEST | verify PROJECT BUNDLE SHA DIGEST",
                  file=sys.stderr)
            return 2
        print(json.dumps({"project": value["application"], "archive": "verified",
                          "source_sha": value["source_sha"],
                          "source_artifact_digest": value["source_artifact_digest"],
                          "publication_authorized": False, "deployment": "not-executed"},
                         sort_keys=True))
        return 0
    except (ValueError, OSError):
        print("REGISTERED_WEB_PACKAGE_BLOCKED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
