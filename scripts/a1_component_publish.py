#!/usr/bin/env python3
"""Publish exact public source/provenance via immutable SHA-named Infra release.

This is staging component transport, not a game release or a host installer.
The publisher never overwrites an asset, accepts arbitrary input paths as
release names, publishes host data, or modifies a running service.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import a1_component_package as package

REPO = "evilsysadmin/shadowops-infra"
SIGNER = REPO + "/.github/workflows/a1-component-package.yml"
NAMES = ("component.json", "component.sigstore.jsonl")
BUNDLE_LIMIT = 512 * 1024


def gh(*args):
    return subprocess.run(["gh", *args], capture_output=True, timeout=90)


def cli(run, *args):
    r = run(*args)
    package.require(r.returncode == 0, "github-release-operation-failed")
    return r.stdout


def bounded(path, limit):
    package.require(path.is_file() and not path.is_symlink() and
                    0 < path.stat().st_size <= limit, "unsafe-asset")
    return path.read_bytes()


def verify(root, sha, run):
    raw = bounded(root / NAMES[0], package.MAX_PACKAGE)
    package.decode(raw, sha)
    bounded(root / NAMES[1], BUNDLE_LIMIT)
    cli(run, "attestation", "verify", str(root / NAMES[0]), "--bundle",
        str(root / NAMES[1]), "--repo", REPO, "--signer-workflow", SIGNER,
        "--source-ref", "refs/heads/main", "--source-digest", sha,
        "--predicate-type", "https://slsa.dev/provenance/v1")
    return raw


def release_view(tag, sha, run, missing=False):
    r = run("release", "view", tag, "--repo", REPO,
            "--json", "tagName,targetCommitish,isDraft,assets")
    if missing and r.returncode != 0 and r.stderr.strip() == b"release not found":
        return None
    package.require(r.returncode == 0 and len(r.stdout) <= 32768,
                    "release-metadata-unavailable")
    value = json.loads(r.stdout, object_pairs_hook=package.unique)
    package.require(isinstance(value, dict) and value.get("tagName") == tag
                    and value.get("targetCommitish") == sha
                    and type(value.get("isDraft")) is bool
                    and isinstance(value.get("assets"), list), "release-boundary-mismatch")
    assets = {}
    for entry in value["assets"]:
        package.require(isinstance(entry, dict) and entry.get("name") in NAMES
                        and entry["name"] not in assets and type(entry.get("size")) is int
                        and 0 < entry["size"] <= (BUNDLE_LIMIT if entry["name"] == NAMES[1]
                                                  else package.MAX_PACKAGE), "release-asset-mismatch")
        assets[entry["name"]] = entry["size"]
    package.require(value["isDraft"] or set(assets) == set(NAMES), "incomplete-public-release")
    return value["isDraft"], assets


def download(tag, assets, root, run):
    for name in assets:
        cli(run, "release", "download", tag, "--repo", REPO, "--pattern", name,
            "--dir", str(root))
        package.require((root / name).stat().st_size == assets[name], "download-size-mismatch")


def tag_current(tag, sha, run, missing=False):
    result = run("api", "repos/" + REPO + "/git/ref/tags/" + tag)
    if missing and result.returncode != 0 and result.stderr.strip() == b"gh: Not Found (HTTP 404)":
        # No guessing on API access/transport errors. A foreign existing tag
        # can never acquire an A1 package through this publisher.
        value = json.loads(result.stdout, object_pairs_hook=package.unique)
        package.require(value.get("message") == "Not Found", "tag-metadata-unavailable")
        return False
    package.require(result.returncode == 0 and len(result.stdout) <= 32768,
                    "tag-metadata-unavailable")
    value = json.loads(result.stdout, object_pairs_hook=package.unique)
    package.require(value.get("ref") == "refs/tags/" + tag
                    and value.get("object", {}).get("type") == "commit"
                    and value["object"]["sha"] == sha, "release-tag-mismatch")
    return True


def publish(root, sha, run=gh):
    package.require(package.SHA.fullmatch(sha), "invalid-source")
    desired = verify(root, sha, run)
    tag = "a1-staging-components-" + sha
    observed = release_view(tag, sha, run, missing=True)
    if observed is None:
        tag_current(tag, sha, run, missing=True)
        # Draft first; no public partial transport if upload fails.
        cli(run, "release", "create", tag, "--repo", REPO, "--target", sha,
            "--draft", "--title", "A1 staging component " + sha[:12],
            "--notes", "Public tracked source + Sigstore provenance only; no runtime deployment.")
        observed = release_view(tag, sha, run)
    draft, assets = observed
    with tempfile.TemporaryDirectory(prefix="a1-component-transport-") as tmp:
        downloaded = Path(tmp)
        download(tag, assets, downloaded, run)
        if NAMES[0] in assets:
            package.require(bounded(downloaded / NAMES[0], package.MAX_PACKAGE) == desired,
                            "public-source-mismatch")
        if NAMES[1] in assets and NAMES[0] not in assets:
            # Existing partial bundle may be valid even when the data upload
            # was interrupted. Verify with the exact desired public bytes.
            (downloaded / NAMES[0]).write_bytes(desired)
            verify(downloaded, sha, run)
        if set(assets) == set(NAMES):
            verify(downloaded, sha, run)
        if not draft:
            tag_current(tag, sha, run)
            return "already-published"
        for name in NAMES:
            if name not in assets:
                cli(run, "release", "upload", tag, str(root / name), "--repo", REPO)
        finaldraft, finalassets = release_view(tag, sha, run)
        package.require(finaldraft and set(finalassets) == set(NAMES), "draft-incomplete")
        with tempfile.TemporaryDirectory(prefix="a1-component-final-") as verified:
            final = Path(verified)
            download(tag, finalassets, final, run)
            package.require(verify(final, sha, run) == desired, "public-source-mismatch")
    # Never edit or replace already-published release content.
    tag_current(tag, sha, run, missing=True)
    cli(run, "release", "edit", tag, "--repo", REPO, "--draft=false")
    published, finalassets = release_view(tag, sha, run)
    package.require(not published and set(finalassets) == set(NAMES), "release-not-published")
    tag_current(tag, sha, run)
    return "published"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--package-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        # The actual publication entry point only runs on canonical Infra main.
        package.require(os.environ.get("GITHUB_REPOSITORY") == REPO
                        and os.environ.get("GITHUB_REF") == "refs/heads/main"
                        and os.environ.get("GITHUB_SHA") == args.source
                        and os.environ.get("GITHUB_EVENT_NAME") in {"push", "workflow_dispatch"},
                        "publication-not-authorized")
        status = publish(args.package_dir, args.source)
        print("A1_COMPONENT_TRANSPORT_OK status=" + status + " source_sha="
              + args.source + " mutation_authorized=false")
        return 0
    except Exception:
        print("A1_COMPONENT_TRANSPORT_BLOCKED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
