#!/usr/bin/env python3
"""Deny-only portal fallback, not an unprotected historical rollback.

The existing registered-game holding bytes/probes are reused without granting
the root staging portal a generic descriptor or a deploy entrypoint.
"""
from concurrent.futures import ThreadPoolExecutor
import time
import hashlib
import json
from pathlib import Path
import re
import sys

import portal_cutover_preflight as cutover
import portal_pages as portal
import project_pages_inventory as pages
import project_registered_holding as holding

SHA = re.compile(r"[a-f0-9]{40}\Z")
PATHS = (*holding.PATHS, "/api/universe-portal/session", "/_shadowops/session.js")


class RollbackBlocked(ValueError):
    pass


def verify(directory, sha):
    if not isinstance(sha, str) or not SHA.fullmatch(sha):
        raise RollbackBlocked("Exact holding source revision required")
    if (directory.is_symlink() or not directory.is_dir()
            or {p.name for p in directory.iterdir()} != set(holding.FILES)):
        raise RollbackBlocked("Unexpected holding shell contents")
    files = {}
    for name, content in sorted(holding.FILES.items()):
        path = directory / name
        if (path.is_symlink() or not path.is_file() or path.stat().st_size != len(content)
                or path.read_bytes() != content):
            raise RollbackBlocked("Holding shell bytes differ")
        files[name] = hashlib.sha256(content).hexdigest()
    data = {"project": portal.PROJECT, "hostname": portal.HOST,
            "source_sha": sha, "mode": "deny-only", "files": files}
    digest = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {**data, "manifest_sha256": digest,
            "commit_message": "PORTAL_DENY_ONLY_HOLDING sha256:" + digest,
            "publication_authorized": False, "game_ready": False}


def prepare(directory, sha):
    if not isinstance(sha, str) or not SHA.fullmatch(sha):
        raise RollbackBlocked("Exact holding source revision required")
    if directory.exists() or directory.is_symlink() or not directory.parent.is_dir():
        raise RollbackBlocked("New holding directory required")
    directory.mkdir(mode=0o700)
    for name, content in holding.FILES.items():
        (directory / name).write_bytes(content)
    return verify(directory, sha)


def canonical_holding(snapshot, package):
    observed, _, drift, bound = cutover.policy(snapshot)
    if drift:
        raise RollbackBlocked("Holding requires fail-closed public fetch policy")
    deployment = snapshot.get("canonical_deployment")
    pair = pages.canonical_identity(deployment)
    if (pair[0] != package["source_sha"]
            or deployment["deployment_trigger"]["metadata"].get("commit_message")
            != package["commit_message"]):
        raise RollbackBlocked("Canonical holding receipt does not match exact package")
    return pair, {"config": observed, "bound": bound}


def denial_matrix(check, *, attempts=2, pause=time.sleep):
    targets=[(host,path,method) for host in (portal.HOST,portal.TARGET)
             for path in PATHS for method in ("GET","HEAD","POST")]
    # Retry only observations, never a deployment. Require one entire
    # successful matrix with all original exact headers/body/method checks.
    for attempt in range(attempts):
        errors=[]
        with ThreadPoolExecutor(max_workers=6) as pool:
            jobs=[pool.submit(check,*target) for target in targets]
            for job in jobs:
                try:
                    job.result()
                except holding.HoldingBlocked as exc:
                    errors.append(exc)
        if not errors:
            return len(targets)
        if attempt+1==attempts:
            raise errors[0]
        pause(2)


def observe(directory, sha, client, *, check=holding.probe):
    """Return exact canonical deny-only rollback evidence in memory.

    Only a trusted publisher may subsequently use the pinned deployment ID.
    No publication or rollback is performed here. Historical aliases remain a
    separate provider inventory/guest audit; this is not full history proof.
    """
    package = verify(directory, sha)
    snapshot = cutover.owned_snapshot(client)
    predecessor, policy = canonical_holding(snapshot, package)
    # The canonical custom hostname and main Pages alias exercise the same
    # reviewed deny-only Worker. Never send a credential or follow a redirect.
    count = denial_matrix(check)
    after = cutover.owned_snapshot(client)
    if canonical_holding(after, package) != (predecessor, policy):
        raise RollbackBlocked("Holding canonical identity or policy changed")
    return {"project": portal.PROJECT, "source_sha": sha,
            "manifest_sha256": package["manifest_sha256"], "deployment_id": predecessor[1],
            "mode": "deny-only", "guest_checks": count,
            "publication_authorized": False, "game_ready": False}


def main(args):
    # CI runs the offline package only. The optional observe call is GET-only
    # provider metadata plus anonymous denial probes of a previously deployed
    # exact holding; no provider credentials are needed to prepare/verify.
    try:
        if len(args) != 3 or args[0] not in ("prepare", "verify", "observe"):
            return 64
        action, directory, sha = args[0], Path(args[1]), args[2]
        if action == "prepare":
            result = prepare(directory, sha)
        elif action == "verify":
            result = verify(directory, sha)
        else:
            import os
            result = observe(directory, sha, cutover.Reader(os.environ))
            # The pinned deployment ID is only for in-process operator use.
            result.pop("deployment_id")
        print("PORTAL_HOLDING_" + ("OBSERVED" if action == "observe" else "SEALED")
              + " " + json.dumps(result, sort_keys=True))
        return 0
    except Exception:
        print("PORTAL_HOLDING_BLOCKED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
