#!/usr/bin/env python3
"""Build a public, inert, exact-source package for the sole A1 staging pilot.

The envelope contains one already-public tracked source file. It cannot
declare paths, permissions, commands, services or new privileges. Verifying
the envelope is necessary but never sufficient to authorize host mutation.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
COMPONENT = "chronicles-api-wrapper"
SOURCE = "host/chronicles-api-deploy.py"
SHA = re.compile(r"[0-9a-f]{40}\Z")
HASH = re.compile(r"sha256:[0-9a-f]{64}\Z")
MAX_SOURCE = 128 * 1024
MAX_PACKAGE = 192 * 1024


class Blocked(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Blocked(reason)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate-key")
        result[key] = value
    return result


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def encode(source_sha, data):
    require(isinstance(source_sha, str) and SHA.fullmatch(source_sha), "invalid-source")
    require(isinstance(data, bytes) and 0 < len(data) <= MAX_SOURCE, "invalid-size")
    value = {"schema": 1, "environment": "staging", "component": COMPONENT,
             "source_sha": source_sha, "payload_sha256": digest(data),
             "payload": base64.b64encode(data).decode("ascii")}
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def decode(raw, expected_sha):
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_PACKAGE, "invalid-size")
    require(isinstance(expected_sha, str) and SHA.fullmatch(expected_sha), "invalid-source")
    try:
        value = json.loads(raw, object_pairs_hook=unique)
        require(isinstance(value, dict) and set(value) == {
            "schema", "environment", "component", "source_sha", "payload_sha256", "payload"
        }, "invalid-envelope")
        require(type(value["schema"]) is int and value["schema"] == 1
                and value["environment"] == "staging" and value["component"] == COMPONENT
                and value["source_sha"] == expected_sha, "envelope-boundary-mismatch")
        require(isinstance(value["payload_sha256"], str)
                and HASH.fullmatch(value["payload_sha256"])
                and isinstance(value["payload"], str), "invalid-payload")
        data = base64.b64decode(value["payload"], validate=True)
        require(0 < len(data) <= MAX_SOURCE and digest(data) == value["payload_sha256"],
                "payload-integrity-mismatch")
        require(encode(expected_sha, data) == raw, "noncanonical-envelope")
        return {"source_sha": expected_sha, "payload_sha256": value["payload_sha256"]}, data
    except (UnicodeError, binascii.Error, TypeError, RecursionError, json.JSONDecodeError):
        raise Blocked("invalid-envelope") from None


def build(repo, source_sha):
    # Reuse the common installed-component inventory, not another target map.
    from a1_component_manifest import manifest, revision, tracked
    revision(repo, source_sha)
    spec = manifest(repo, source_sha)
    files = next(c["files"] for c in spec["components"]
                 if c["id"] == COMPONENT and c["stage"] == "pilot-observe")
    require(files == [{"source": SOURCE, "target": "/usr/local/sbin/shadowops-chronicles-api",
                       "mode": "0755"}], "unreviewed-component-scope")
    return encode(source_sha, tracked(repo, source_sha, SOURCE))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        raw = build(ROOT, args.source)
        metadata, _ = decode(raw, args.source)
        with args.output.open("xb") as stream:
            stream.write(raw)
        print("A1_COMPONENT_PACKAGE_OK component=" + COMPONENT + " source_sha="
              + metadata["source_sha"] + " payload=" + metadata["payload_sha256"]
              + " package=" + digest(raw) + " mutation_authorized=false")
        return 0
    except (ValueError, StopIteration, OSError, RuntimeError):
        print("A1_COMPONENT_PACKAGE_BLOCKED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
