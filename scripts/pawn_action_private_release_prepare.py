#!/usr/bin/env python3
"""Download only the exact admitted Godot artifact, then prepare a private candidate.

Never execute source code, expose assets, write Cloudflare or publish a pointer.
The cross-repository Actions token stays on api.github.com, never the signed URL.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import urllib.error
import urllib.parse
import urllib.request

from pawn_action_locked_pages_deploy import NoRedirect
from pawn_action_source_admission import (
    AdmissionError, GithubReader, MAX_ZIP, REPO, admit, verify_archive,
)
import pawn_action_web_package as pkg


def signed_url(url):
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ""
        if (parts.scheme != "https" or parts.username is not None
                or parts.password is not None or parts.port not in (None, 443)
                or parts.fragment or not parts.path or not parts.query
                or not (host.endswith(".blob.core.windows.net")
                        or host.endswith(".actions.githubusercontent.com"))):
            raise ValueError()
    except (ValueError, TypeError):
        raise AdmissionError("Unrecognized GitHub signed artifact destination") from None
    return url


def download(token, receipt, output, *, opener=None):
    if not token or type(receipt.get("artifact_id")) is not int or receipt["artifact_id"] <= 0:
        raise AdmissionError("Source Actions credential and admitted artifact required")
    if output.exists() or output.is_symlink() or not output.parent.is_dir():
        raise AdmissionError("Artifact destination must be a new local file")
    client = opener if opener is not None else urllib.request.build_opener(NoRedirect())
    api = f"https://api.github.com/repos/{REPO}/actions/artifacts/{receipt['artifact_id']}/zip"
    request = urllib.request.Request(api, headers={
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    try:
        try:
            with client.open(request, timeout=20):
                raise AdmissionError("Expected GitHub signed artifact redirect")
        except urllib.error.HTTPError as error:
            if error.code != 302 or not error.headers:
                raise AdmissionError("GitHub artifact download authorization unavailable") from None
            url = signed_url(error.headers.get("Location", ""))
        # No Authorization on this request. A second redirect is refused.
        with client.open(urllib.request.Request(url), timeout=60) as response:
            if response.status != 200 or response.geturl() != url:
                raise AdmissionError("Artifact download response unverified")
            with output.open("xb") as stream:
                size = 0
                while True:
                    data = response.read(1024 * 1024)
                    if not data:
                        break
                    size += len(data)
                    if size > MAX_ZIP:
                        raise AdmissionError("Artifact download exceeds ZIP budget")
                    stream.write(data)
        verify_archive(output, receipt["artifact_digest"])
    except (AdmissionError, OSError, ValueError):
        output.unlink(missing_ok=True)
        raise AdmissionError("Exact source artifact download or SHA256 validation failed") from None


def prepare(sha, directory, token, *, allow_ancestor=False):
    receipt = admit(GithubReader(token), sha, **({"allow_ancestor": True} if allow_ancestor else {}))
    if directory.exists() or directory.is_symlink() or not directory.parent.is_dir():
        raise AdmissionError("Release workspace must be new")
    directory.mkdir(mode=0o700)
    archive = directory / "source.zip"
    download(token, receipt, archive)
    manifest = pkg.prepare(archive, receipt["artifact_digest"], sha,
                           receipt["run_id"], receipt["artifact_id"], directory / "candidate")
    return {"sourceSha": sha, "release": manifest["release"],
            "confirmation": "pawn-action/releases/" + manifest["release"],
            "artifactId": receipt["artifact_id"], "writes": 0}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = prepare(args.source_sha, args.out, os.environ.get("GH_TOKEN", ""),
                         allow_ancestor=os.environ.get("PAWN_ACTION_QUEUED_RELEASE") == "1")
        print("PAWN_ACTION_PRIVATE_RELEASE_PREPARED " + json.dumps(result, sort_keys=True))
        return 0
    except (AdmissionError, OSError, ValueError):
        print("PAWN_ACTION_PRIVATE_RELEASE_BLOCKED: source admission, artifact or local packaging failed",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
