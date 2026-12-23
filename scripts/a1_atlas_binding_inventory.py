#!/usr/bin/env python3
"""Read-only Identity staging binding census; never reads secret contents.

A known path is evidence of a mount, not evidence of DB identity, permissions,
consumer readiness or a successful migration. Unknown paths are not printed.
Run locally on the authorized A1 with existing Docker read access.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys

PROJECT = "shadowops-identity-staging"
TARGET = "/run/secrets/identity-staging.json"
ROOT = "/etc/shadowops/identity-staging/"
CANONICAL = ROOT + "atlas-active-service.json"
KNOWN = {
    CANONICAL: "atlas-canonical-path",
    ROOT + "atlas-registration-invite-service.json": "atlas-invitation-policy-path",
    ROOT + "service.json": "local-policy-path",
    ROOT + "atlas-service.json": "atlas-base-path",
    **{ROOT + "atlas-" + name + "-service.json": "atlas-" + name + "-checkpoint"
       for name in ("snooker", "staradvs", "tactical", "cyberradar", "bridgesquad", "pawn-action")},
}
ID = re.compile(r"[0-9a-f]{12,64}")
SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"ghcr[.]io/evilsysadmin/shadowops-identity@sha256:[0-9a-f]{64}")
FORMAT = ('{"id":{{json .Id}},"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
          '"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
          '"running":{{json .State.Running}},"image":{{json .Config.Image}},'
          '"revision":{{json (index .Config.Labels "org.opencontainers.image.revision")}},'
          '"mounts":{{json .Mounts}}}')


class InventoryBlocked(ValueError):
    pass


def command(args, runner=subprocess.run):
    try:
        result = runner(args, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        raise InventoryBlocked("docker-unavailable") from None
    if result.returncode or len(result.stdout) > 256000:
        raise InventoryBlocked("docker-inventory-failed")
    return result.stdout


def census(runner=subprocess.run):
    ids = command(["docker", "ps", "-aq", "--no-trunc", "--filter",
                   "label=com.docker.compose.project=" + PROJECT, "--filter",
                   "label=com.docker.compose.service=identity"], runner).splitlines()
    if len(ids) != 1 or not ID.fullmatch(ids[0]):
        raise InventoryBlocked("identity-missing-or-ambiguous")
    raw = command(["docker", "inspect", "--type", "container", "--format", FORMAT, ids[0]], runner)
    try:
        row = json.loads(raw)
    except ValueError:
        raise InventoryBlocked("invalid-docker-metadata") from None
    if not isinstance(row, dict) or row.get("id") != ids[0]:
        raise InventoryBlocked("identity-inspection-race")
    return classify(row)


def classify(row):
    if (row.get("project") != PROJECT or row.get("service") != "identity"
            or row.get("running") is not True):
        raise InventoryBlocked("identity-not-running-or-wrong-owner")
    mounts = row.get("mounts")
    if not isinstance(mounts, list) or not all(isinstance(m, dict) for m in mounts):
        raise InventoryBlocked("invalid-mount-metadata")
    matches = [m for m in mounts if m.get("Destination") == TARGET]
    if len(matches) != 1:
        raise InventoryBlocked("identity-config-missing-or-ambiguous")
    mount = matches[0]
    if mount.get("Type") != "bind" or mount.get("RW") is not False:
        raise InventoryBlocked("identity-config-not-readonly-bind")
    source = mount.get("Source")
    if not isinstance(source, str) or source not in KNOWN:
        raise InventoryBlocked("unknown-config-path")
    image, revision = row.get("image"), row.get("revision")
    if not isinstance(image, str) or not DIGEST.fullmatch(image):
        raise InventoryBlocked("identity-image-not-pinned")
    if not isinstance(revision, str) or not SHA.fullmatch(revision):
        raise InventoryBlocked("identity-revision-unavailable")
    return {
        "schema_version": 1,
        "service": "identity-staging",
        "binding": KNOWN[source],
        "image": image,
        "revision": revision,
        "mount_verified": True,
        "database_binding_verified": False,
        "atlas_permissions_verified": False,
        "consumer_readiness_verified": False,
        "canonical_migration_verified": False,
    }


def main():
    if len(sys.argv) != 1:
        print("A1_ATLAS_BINDING_BLOCKED unexpected-arguments", file=sys.stderr)
        return 2
    try:
        report = census()
    except InventoryBlocked as exc:
        print("A1_ATLAS_BINDING_BLOCKED " + str(exc), file=sys.stderr)
        return 1
    print("A1_ATLAS_BINDING_OBSERVED " + json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
