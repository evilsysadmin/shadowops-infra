"""Deployment-bound composite receipt, not independent byte attestation.

Only the existing trusted publisher supplies the tag after package verification.
Provider metadata readback is advisory until its live behavior is established.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

import project_release_admission as admission
import tactical_promotion_publish as promotion
import tactical_release_package as package
import tactical_staging_publish as publisher

TAG = re.compile(r"shadowops-release-v1:[a-f0-9]{64}\Z")
SHA256 = re.compile(r"[a-f0-9]{64}\Z")

def composite(source_sha, artifact_digest, worker_digest):
    if (not isinstance(source_sha, str) or not package.HEX.fullmatch(source_sha)
            or not isinstance(artifact_digest, str)
            or not package.source.DIGEST.fullmatch(artifact_digest)
            or not isinstance(worker_digest, str) or not SHA256.fullmatch(worker_digest)):
        raise ValueError("invalid composite inputs")
    identity = {"schema": 1, "application": "tactical-shadowops",
                "environment": "staging", "source_sha": source_sha,
                "source_artifact_digest": artifact_digest,
                "worker_sha256": worker_digest}
    data = json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("ascii")
    return "shadowops-release-v1:" + hashlib.sha256(data).hexdigest()

def verified_tag(root, sha, digest):
    manifest = package.verify(root, sha, digest)
    return composite(sha, digest, manifest["files"]["_worker.js"]["sha256"])

def canonical_tag(project, source_sha):
    deployment = project.get("canonical_deployment")
    if not isinstance(deployment, dict):
        return "missing-canonical", None
    trigger = deployment.get("deployment_trigger")
    metadata = trigger.get("metadata") if isinstance(trigger, dict) else None
    latest = deployment.get("latest_stage")
    if (deployment.get("environment") != "production"
            or deployment.get("is_skipped") is not False
            or not isinstance(latest, dict) or latest.get("status") != "success"
            or not isinstance(trigger, dict) or trigger.get("type") != "ad_hoc"
            or not isinstance(metadata, dict) or metadata.get("branch") != "main"
            or metadata.get("commit_dirty") is not False
            or metadata.get("commit_hash") != source_sha):
        return "canonical-mismatch", None
    message = metadata.get("commit_message")
    if not isinstance(message, str) or not TAG.fullmatch(message):
        return "unmarked", None
    return "marked", message

def observe(client, sha, expected, *, attempts=4, sleep=time.sleep):
    if not isinstance(sha, str) or not package.HEX.fullmatch(sha):
        raise ValueError("invalid source SHA")
    if not isinstance(expected, str) or not TAG.fullmatch(expected):
        raise ValueError("invalid expected composite")
    if type(attempts) is not int or not 1 <= attempts <= 4:
        raise ValueError("invalid observation budget")
    for index in range(attempts):
        state, actual = canonical_tag(publisher.require_private(client), sha)
        if state == "marked":
            state = "match" if actual == expected else "mismatch"
        if state == "match" or index == attempts - 1:
            return state
        sleep(3)

def observe_current(client, reader, policy, sha):
    """Compare current canonical metadata with strict current source evidence.

    No archive download, no mutation and no authority to refresh. A mismatch
    may be a new artifact digest or a Worker change; do not infer which.
    """
    proof = admission.admit(reader, sha, policy)
    if proof.get("source_sha") != sha:
        raise ValueError("unexpected admitted source")
    expected = composite(sha, proof["artifact_digest"],
                         package.digest(package.EDGE.read_bytes()))
    state = observe(client, sha, expected, attempts=1)
    if admission.current_sha(reader, policy) != sha:
        return "source-advanced", expected
    return state, expected


def main(argv):
    try:
        if len(argv) == 5 and argv[1] == "tag":
            print(verified_tag(Path(argv[2]), argv[3], argv[4]))
            return 0
        if len(argv) == 5 and argv[1] == "observe":
            expected = verified_tag(Path(argv[2]), argv[3], argv[4])
            state = observe(publisher.Client(os.environ), argv[3], expected)
            print("TACTICAL_COMPOSITE_OBSERVATION status=" + state
                  + " expected=" + expected + " authority=advisory")
            return 0 if state == "match" else 1
        if len(argv) == 3 and argv[1] == "observe-current":
            policy, reader = promotion.policy_and_reader(os.environ.get("GH_TOKEN", ""))
            state, expected = observe_current(publisher.Client(os.environ), reader, policy, argv[2])
            print("TACTICAL_COMPOSITE_CURRENT status=" + state
                  + " expected=" + expected + " authority=advisory archive=not-verified")
            return 0 if state == "match" else 1
        raise ValueError("invalid receipt command")
    except Exception as exc:
        # Never output provider responses, arbitrary commit messages or secrets.
        print("TACTICAL_COMPOSITE_BLOCKED type=" + type(exc).__name__, file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main(sys.argv))
