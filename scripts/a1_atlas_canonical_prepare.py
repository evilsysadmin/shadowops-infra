#!/usr/bin/env python3
"""Explicit root-local, creation-only canonical candidate preparation.

Never activates, rotates or overwrites a config. The reviewed operator holds
the existing staging deploy lock and supplies a trusted checkout.
"""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import stat
import sys

import a1_atlas_binding_inventory as inventory
import a1_atlas_doctor as doctor
import a1_atlas_mounted_inode as mount
import a1_atlas_plan as plan
from identity_staging_atlas_lock import DEFAULT_STATE, exclusive

TARGET = Path(inventory.CANONICAL)
ROOT = TARGET.parent


class PrepareBlocked(ValueError):
    pass


def pending_clear(state):
    try:
        (state / "atlas-deploy-pending.json").lstat()
    except FileNotFoundError:
        return
    raise PrepareBlocked("pending-transition")


def inactive_candidate(path, runner=None):
    """Refuse any Docker bind of target, ancestor or existing inode."""
    def run(args):
        cmd = ["docker", "--host", "unix:///var/run/docker.sock", *args]
        return inventory.command(cmd) if runner is None else inventory.command(cmd, runner)
    ids = run(["ps", "-aq", "--no-trunc"]).splitlines()
    if len(ids) > 256 or len(set(ids)) != len(ids) or any(
            len(i) != 64 or not inventory.ID.fullmatch(i) for i in ids):
        raise PrepareBlocked("invalid-container-inventory")
    try:
        target_meta = path.lstat()
    except FileNotFoundError:
        target_meta = None
    if not ids:
        raise PrepareBlocked("container-inventory-empty")
    # Inspect bounded batches; never include environment or private contents.
    for offset in range(0, len(ids), 16):
        batch = ids[offset:offset+16]
        lines = run(["inspect", "--type", "container", "--format", "{{json .Mounts}}", *batch]).splitlines()
        if len(lines) != len(batch):
            raise PrepareBlocked("incomplete-container-inventory")
        for line in lines:
            mounts = json.loads(line)
            if not isinstance(mounts, list):
                raise PrepareBlocked("invalid-container-mounts")
            for item in mounts:
                if not isinstance(item, dict):
                    raise PrepareBlocked("invalid-container-mounts")
                if item.get("Type") != "bind":
                    continue
                source = item.get("Source")
                if not isinstance(source, str) or not os.path.isabs(source):
                    raise PrepareBlocked("invalid-bind-source")
                source = os.path.realpath(source)
                if os.path.commonpath([str(path), source]) == source:
                    raise PrepareBlocked("candidate-exposed-by-bind")
                if target_meta is not None:
                    meta = os.stat(source)
                    if (meta.st_dev, meta.st_ino) == (target_meta.st_dev, target_meta.st_ino):
                        raise PrepareBlocked("candidate-exposed-by-bind")
    if run(["ps", "-aq", "--no-trunc"]).splitlines() != ids:
        raise PrepareBlocked("container-inventory-changed")


def strict_load(path):
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != 65532
            or before.st_gid != 65532 or before.st_nlink != 1
            or stat.S_IMODE(before.st_mode) != 0o400
            or not 0 < before.st_size <= doctor.MAX_BYTES):
        raise PrepareBlocked("untrusted-private-config")
    value = doctor.read_private(path)
    after = path.lstat()
    def fingerprint(meta):
        return (meta.st_dev, meta.st_ino, meta.st_mode, meta.st_uid, meta.st_gid,
                meta.st_nlink, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns)
    if fingerprint(before) != fingerprint(after):
        raise PrepareBlocked("private-config-changed")
    return value


def stage(manifest, registered, *, observe, prove_mount, load, inactive, create):
    plan.desired(manifest)
    first_observation = observe()
    first = first_observation[0]
    reverse = {label: Path(path) for path, label in inventory.KNOWN.items()}
    active = reverse.get(first.get("binding"))
    if active is None or first["binding"] == "local-policy-path":
        raise PrepareBlocked("atlas-binding-not-observed")

    def verify():
        evidence = prove_mount()
        if (evidence.get("mounted_inode_matches_host") is not True
                or any(evidence.get(k) != first.get(k) for k in ("binding", "image", "revision"))
                or observe() != first_observation):
            raise PrepareBlocked("active-mount-not-proven")

    verify()
    config = load(active)
    doctor.audit_config(config, registered)
    snapshot = plan.encoded(config)
    if active == TARGET:
        verify()
        if plan.encoded(load(active)) != snapshot:
            raise PrepareBlocked("active-config-changed")
        status = "canonical-already-mounted"
    else:
        inactive(TARGET)
        try:
            candidate = load(TARGET)
        except FileNotFoundError:
            candidate = None
        if candidate is not None and plan.encoded(candidate) != snapshot:
            raise PrepareBlocked("candidate-conflict")
        verify()
        if plan.encoded(load(active)) != snapshot:
            raise PrepareBlocked("active-config-changed")
        if candidate is None:
            # Existing helper uses an atomic non-overwriting hard link.
            create(TARGET, config)
            status = "candidate-created"
        else:
            status = "candidate-equivalent"
        inactive(TARGET)
        verify()
        if plan.encoded(load(TARGET)) != snapshot or plan.encoded(load(active)) != snapshot:
            raise PrepareBlocked("candidate-or-active-changed")
    return {"schema_version": 1, "environment": "staging",
            "status": status, "observed_binding": first["binding"],
            "observed_image": first["image"], "observed_revision": first["revision"],
            "activation_performed": False, "apply_admitted": False}


def reviewed_prepare():
    path = Path(__file__).resolve().parents[1] / "host/identity-atlas-staging-prepare.py"
    spec = importlib.util.spec_from_file_location("atlas_existing_prepare", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    if sys.argv[1:] != ["prepare"] or os.geteuid() != 0 or not sys.stdin.isatty():
        print("A1_ATLAS_PREPARE_BLOCKED explicit-root-terminal-required", file=sys.stderr)
        return 2
    try:
        manifest = doctor.decode(plan.MANIFEST.read_bytes())
        registered = doctor.registered_audiences(doctor.decode(doctor.CONTRACT.read_bytes()))
        helper = reviewed_prepare()
        helper.trusted_dir(ROOT)
        helper.trusted_dir(DEFAULT_STATE)
        with exclusive(DEFAULT_STATE):
            pending_clear(DEFAULT_STATE)
            def create(path, config):
                helper._write_new(path, config, 65532)
                fd = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            result = stage(manifest, registered, observe=mount.observe,
                           prove_mount=mount.audit, load=strict_load,
                           inactive=inactive_candidate, create=create)
    except PrepareBlocked as exc:
        print("A1_ATLAS_PREPARE_BLOCKED " + str(exc), file=sys.stderr)
        return 1
    except Exception:
        print("A1_ATLAS_PREPARE_BLOCKED preparation-unverified-inspect-before-retry", file=sys.stderr)
        return 1
    print("A1_ATLAS_PREPARE_RESULT " + json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
