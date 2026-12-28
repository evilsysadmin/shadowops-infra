#!/usr/bin/env python3
"""Offline release candidate for registered private-R2 projects.

Turns an admitted Godot or Vite Web export ZIP into an immutable runtime tree and a
deterministic release.json for the project's private bucket. No GitHub or
Cloudflare calls, no upload, no pointer: publishAuthorized is always false.
The content ID uses the same algorithm as Pawn Action's package.
"""
import argparse
import hashlib
import io
import json
import os
import re
from html.parser import HTMLParser
from pathlib import Path
import stat
import sys
import tempfile
import zipfile

import project_onboarding as onboarding
import project_private_r2 as private_r2
import project_release_admission as admission
import project_player_release_notes as notes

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
    notes.PATH: "application/json; charset=utf-8",
}
REQUIRED = frozenset({"index.html", "index.js", "index.wasm", "index.pck"})
VITE_ASSET = re.compile(r"assets/[A-Za-z0-9][A-Za-z0-9_-]{0,80}-[A-Za-z0-9_-]{8,32}\.(js|css|png|webp|woff2)\Z")
VITE_TYPES = {"js": "text/javascript; charset=utf-8", "css": "text/css; charset=utf-8",
              "png": "image/png", "webp": "image/webp", "woff2": "font/woff2"}
VITE_MAX_FILES = 64
VITE_MAX_FILE = 8 * 1024 * 1024
VITE_MAX_BYTES = 32 * 1024 * 1024



class PackageError(ValueError):
    pass



def content_type(profile, name):
    """Closed path/MIME profile. Never infer from arbitrary uploaded names."""
    if profile == private_r2.PROFILE:
        return CONTENT_TYPES.get(name)
    if profile == private_r2.VITE_PROFILE:
        if name in ("index.html", notes.PATH):
            return CONTENT_TYPES[name]
        match = VITE_ASSET.fullmatch(name)
        return VITE_TYPES[match.group(1)] if match else None
    raise PackageError("Unknown private R2 asset profile")


def limits(profile):
    if profile == private_r2.PROFILE:
        return len(REQUIRED), len(CONTENT_TYPES), MAX_FILE, MAX_BYTES
    if profile == private_r2.VITE_PROFILE:
        return 2, VITE_MAX_FILES, VITE_MAX_FILE, VITE_MAX_BYTES
    raise PackageError("Unknown private R2 asset profile")


class ViteEntry(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.refs = set()
        self.modules = set()

    def handle_starttag(self, tag, attrs):
        keys = [key for key, _ in attrs]
        if len(set(keys)) != len(keys):
            raise PackageError("Duplicate Vite HTML attribute")
        values = dict(attrs)
        if (any(key.startswith("on") for key in values) or tag in ("base", "iframe", "object", "embed", "form")
                or (tag == "meta" and "http-equiv" in values)):
            raise PackageError("Unexpected active Vite HTML entry")
        if tag == "script":
            if values.get("type") != "module" or not values.get("src"):
                raise PackageError("Vite entry must use a pinned external module")
            self.ref(values["src"], "js")
            self.modules.add(values["src"])
        if tag == "link":
            if values.get("rel") not in ("stylesheet", "modulepreload"):
                raise PackageError("Unexpected Vite linked resource")
            self.ref(values.get("href"), "css" if values["rel"] == "stylesheet" else "js")

    def ref(self, value, extension):
        if not isinstance(value, str) or not value.startswith("/assets/") or not value.endswith("." + extension):
            raise PackageError("Vite entry references a non-pinned asset")
        name = value[1:]
        if not content_type(private_r2.VITE_PROFILE, name):
            raise PackageError("Vite entry references a non-pinned asset")
        self.refs.add(name)


def validate_contents(profile, contents):
    minimum, maximum, max_file, max_bytes = limits(profile)
    if (not minimum <= len(contents) <= maximum or any(not isinstance(n, str) for n in contents)
            or len({n.casefold() for n in contents}) != len(contents)):
        raise PackageError("Private R2 archive file count or name collision")
    if any(not isinstance(n, str) or not content_type(profile, n)
           or not isinstance(d, bytes) or not 0 < len(d) <= max_file for n, d in contents.items()):
        raise PackageError("Unexpected or empty runtime file")
    if sum(map(len, contents.values())) > max_bytes:
        raise PackageError("Expanded private R2 archive over budget")
    if profile == private_r2.PROFILE:
        if not REQUIRED <= set(contents):
            raise PackageError("Missing Godot HTML, JS, WASM or PCK")
    else:
        if "index.html" not in contents:
            raise PackageError("Missing Vite HTML entry")
        parser = ViteEntry()
        try:
            parser.feed(contents["index.html"].decode("utf-8"))
            parser.close()
        except UnicodeError:
            raise PackageError("Invalid Vite HTML encoding") from None
        if not parser.modules or not parser.refs <= set(contents):
            raise PackageError("Vite entry references missing module or stylesheet")

def context(project, root=onboarding.ROOT):
    item = onboarding.catalog(root).get(project)
    if item is None or item.get("release", {}).get("profile") not in private_r2.PROFILES:
        raise PackageError("No private R2 staging project")
    return {"project": project, "profile": item["release"]["profile"], "policy": onboarding.release_policy(project, root),
            "bucket": private_r2.target(project, root)["bucket"],
            "hostname": item["frontend"]["hostname"]}


def load_archive(path, digest, max_zip, profile=private_r2.PROFILE):
    """Digest-verified bytes, then every entry checked before anything is read out."""
    try:
        data = admission.verified_archive_bytes(Path(path), digest, max_zip)
    except admission.AdmissionError as exc:
        raise PackageError(str(exc)) from None
    minimum, maximum, max_file, max_bytes = limits(profile)
    contents = {}
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if not minimum <= len(infos) <= maximum:
                raise PackageError("Private R2 archive file count outside the profile")
            for info in infos:
                name = info.filename
                mode = stat.S_IFMT(info.external_attr >> 16)
                if (info.is_dir() or info.flag_bits & 1 or mode not in (0, stat.S_IFREG)
                        or info.orig_filename != name or not content_type(profile, name)
                        or name in contents or not 0 < info.file_size <= max_file
                        or (name == notes.PATH and info.file_size > notes.MAX_BYTES)):
                    raise PackageError("Unexpected, unsafe or duplicate private R2 entry")
                total += info.file_size
                if total > max_bytes:
                    raise PackageError("Expanded private R2 archive over budget")
                contents[name] = b""
            if archive.testzip() is not None:
                raise PackageError("Private R2 archive CRC mismatch")
            for info in infos:
                contents[info.filename] = archive.read(info)
    except (OSError, RuntimeError, zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError):
        raise PackageError("Unreadable private R2 archive") from None
    validate_contents(profile, contents)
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
    profile = ctx.get("profile", private_r2.PROFILE)
    validate_contents(profile, contents)
    if notes.PATH in contents:
        if (ctx["project"], profile) not in {("shadowops-black-protocol", private_r2.PROFILE),
                                         ("tactics-of-matthias", private_r2.VITE_PROFILE)}:
            raise PackageError("Player release notes not admitted for this project")
        try:
            notes.validate(contents[notes.PATH], source_sha)
        except ValueError:
            raise PackageError("Invalid player release notes") from None
    digest = hashlib.sha256()
    hashes = {}
    for name, data in sorted(contents.items()):
        if not content_type(profile, name) or not data:
            raise PackageError("Unexpected or empty runtime file")
        hashes[name] = hashlib.sha256(data).hexdigest()
        digest.update(name.encode("utf-8") + b"\0" + hashes[name].encode("ascii")
                      + b"\0" + str(len(data)).encode("ascii") + b"\n")
    release = digest.hexdigest()[:16]
    return {
        "schema": 1,
        "application": ctx["project"],
        "environment": "staging",
        "profile": profile,
        "bucket": ctx["bucket"],
        "hostname": ctx["hostname"],
        "sourceSha": source_sha,
        "sourceArtifact": dict(artifact),
        "release": release,
        "sha256": digest.hexdigest(),
        "publishAuthorized": False,
        "pagesUnsafe": sorted(n for n, d in contents.items() if len(d) > PAGES_FILE_LIMIT),
        "files": {name: {"key": "releases/" + release + "/" + name, "sha256": hashes[name],
                         "bytes": len(contents[name]), "contentType": content_type(profile, name)}
                  for name in sorted(contents)},
    }


def _render(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def prepare(project, zip_path, source_sha, artifact, destination, *, root=onboarding.ROOT):
    ctx = context(project, root)
    contents = load_archive(zip_path, artifact.get("digest") if isinstance(artifact, dict) else None,
                            ctx["policy"].max_zip, ctx["profile"])
    value = manifest(ctx, contents, source_sha, artifact)
    destination = Path(destination).absolute()
    if destination.exists() or destination.is_symlink() or not destination.parent.is_dir():
        raise PackageError("New output directory with an existing parent required")
    with tempfile.TemporaryDirectory(prefix=".private-r2-candidate-", dir=destination.parent) as tmp:
        staged = Path(tmp) / "candidate"
        runtime = staged / "runtime"
        runtime.mkdir(parents=True)
        for name, data in contents.items():
            file = runtime / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(data)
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
        entries = []
        for entry in runtime.iterdir():
            if entry.is_symlink():
                raise PackageError("Unexpected candidate runtime entry")
            if entry.is_dir():
                if ctx["profile"] != private_r2.VITE_PROFILE or entry.name != "assets":
                    raise PackageError("Unexpected candidate runtime directory")
                children = list(entry.iterdir())
                if not children:
                    raise PackageError("Unexpected empty asset directory")
                entries.extend(children)
            else:
                entries.append(entry)
        _, maximum, max_file, max_bytes = limits(ctx["profile"])
        if len(entries) > maximum or any(p.is_symlink() or not p.is_file()
                or not content_type(ctx["profile"], p.relative_to(runtime).as_posix())
                or not 0 < p.stat().st_size <= max_file
                or (p.relative_to(runtime).as_posix() == notes.PATH and p.stat().st_size > notes.MAX_BYTES)
                for p in entries):
            raise PackageError("Unexpected candidate runtime entry")
        if sum(p.stat().st_size for p in entries) > max_bytes:
            raise PackageError("Expanded private R2 candidate over budget")
        contents = {p.relative_to(runtime).as_posix(): p.read_bytes() for p in entries}
    except (OSError, ValueError, UnicodeError):
        raise PackageError("Candidate unreadable") from None
    if not isinstance(value, dict):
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
