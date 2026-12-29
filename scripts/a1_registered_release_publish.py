#!/usr/bin/env python3
"""Sign only canonical tracked staging desire; absence means no publication."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import subprocess

import a1_component_manifest as manifest
import a1_registered_release_data as data
import a1_registered_release_adapter as registered
import a1_component_consumer as component
import a1_component_package as pkg

ROOT = Path(__file__).resolve().parents[1]


def build(repo, sha, lane):
    manifest.revision(repo, sha)
    raw = manifest.tracked(repo, sha, data.desired_path(lane), optional=True)
    if raw is None:
        return None
    tx = data.decode(raw)
    pkg.require(tx["lane"] == lane, "release-data-lane-mismatch")
    project = registered.LANES[lane]
    # A dirty working copy cannot substitute the signed contract.
    for path in (f"config/projects/{project}.json", f"config/registered-backends/{project}.json"):
        pkg.require((repo/path).read_bytes() == manifest.tracked(repo, sha, path),
                    "release-contract-not-exact")
    pkg.require(tx["candidate"]["contract_digest"] == registered.contract_digest(project, repo),
                "release-contract-mismatch")
    return raw


def ci_get_main(url, limit, *, run=subprocess.run):
    """Use only the ephemeral workflow contents-read token and exact main ref.

    This is the hosted signer, not the credential-free installed A1 reader.
    No arbitrary URL, provider output, or credential is logged.
    """
    route = "repos/" + component.REPO + "/git/ref/heads/main"
    pkg.require(url == "https://api.github.com/" + route and limit == 32768
                and bool(os.environ.get("GH_TOKEN")), "release-main-read-not-admitted")
    result = run(["gh", "api", "--hostname", "github.com", "--method", "GET", route],
                 capture_output=True, check=True, timeout=30)
    pkg.require(isinstance(result.stdout, bytes) and 0 < len(result.stdout) <= limit,
                "release-main-response-invalid")
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--lane", choices=tuple(registered.LANES), required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    stage = "context"
    try:
        # Only the workflow's canonical main checkout may prepare signed bytes.
        pkg.require(os.environ.get("GITHUB_REPOSITORY") == component.REPO
                    and os.environ.get("GITHUB_REF") == "refs/heads/main"
                    and os.environ.get("GITHUB_SHA") == args.source
                    and os.environ.get("GITHUB_EVENT_NAME") in ("push", "workflow_dispatch"),
                    "release-data-signing-not-admitted")
        stage = "tracked-desire"
        raw = build(ROOT, args.source, args.lane)
        if raw is None:
            # There is no candidate to sign. Avoid a dependency on an
            # external API for this exact tracked, non-mutating no-op.
            print("A1_REGISTERED_RELEASE_DATA_ABSENT lane=" + args.lane)
            return 0
        stage = "main-before"
        pkg.require(data.protected_main(get=ci_get_main) == args.source, "release-data-main-changed")
        stage = "write-canonical"
        with args.output.open("xb") as file:
            file.write(raw)
        stage = "main-after"
        pkg.require(data.protected_main(get=ci_get_main) == args.source, "release-data-main-changed")
        print("A1_REGISTERED_RELEASE_DATA_READY lane=" + args.lane + " mutation_authorized=false")
        return 0
    except Exception:
        print("A1_REGISTERED_RELEASE_DATA_BLOCKED stage=" + stage, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
