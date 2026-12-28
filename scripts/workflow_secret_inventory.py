#!/usr/bin/env python3
"""Offline inventory of committed GitHub Actions secret consumers; never values."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import yaml

NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
LABEL = re.compile(r"[A-Za-z0-9_.-]{1,100}\Z")
DOT = re.compile(r"(?<![\w.])secrets\.([A-Za-z_][A-Za-z0-9_]*)\b", re.I)
INDEX = re.compile(r"(?<![\w.])secrets\s*\[\s*(['\"])([A-Za-z_][A-Za-z0-9_]*)\1\s*\]", re.I)
ANY_INDEX = re.compile(r"(?<![\w.])secrets\s*\[", re.I)
CONTEXT = re.compile(r"\btoJSON\(\s*secrets\s*\)", re.I)
MAX_FILE = 1024 * 1024


class InventoryError(RuntimeError):
    """Fixed, non-sensitive failure reason."""


def strings(value, active=None):
    """Walk scalars without expanding cyclic YAML aliases."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, (dict, list)):
        active = set() if active is None else active
        if id(value) in active:
            raise InventoryError("recursive YAML alias")
        active.add(id(value))
        for child in value.values() if isinstance(value, dict) else value:
            yield from strings(child, active)
        active.remove(id(value))


def references(value):
    names = set()
    dynamic = False
    for scalar in strings(value):
        names.update(m.group(1).upper() for m in DOT.finditer(scalar))
        indexes = list(INDEX.finditer(scalar))
        names.update(m.group(2).upper() for m in indexes)
        dynamic |= len(list(ANY_INDEX.finditer(scalar))) != len(indexes) or bool(CONTEXT.search(scalar))
    return sorted(names), dynamic


def environment(value):
    if value is None:
        return "none-declared"
    if isinstance(value, dict):
        value = value.get("name")
    return value if isinstance(value, str) and LABEL.fullmatch(value) else "dynamic-or-nonstandard"


def scan_document(raw, *, path, action=False):
    if len(raw) > MAX_FILE:
        raise InventoryError("workflow exceeds size limit")
    try:
        data = yaml.safe_load(raw)
    except (yaml.YAMLError, UnicodeError, RecursionError):
        # YAML errors can quote input. Never echo the original exception.
        raise InventoryError("invalid workflow YAML") from None
    if not isinstance(data, dict):
        raise InventoryError("workflow is not a mapping")
    rows = []

    def record(scope, env, value):
        refs, dynamic = references(value)
        inherit = isinstance(value, dict) and value.get("secrets") == "inherit"
        if refs or dynamic or inherit:
            rows.append({"path": path, "scope": scope, "environment": env,
                         "secrets": refs, "dynamic_lookup": dynamic, "inherits_secrets": inherit})

    if action:
        record("action", "caller-context", data)
        return rows
    jobs = data.get("jobs", {})
    if not isinstance(jobs, dict):
        raise InventoryError("jobs is not a mapping")
    event = data.get("on", data.get(True, {}))  # PyYAML follows YAML 1.1 for `on`.
    call = event.get("workflow_call") if isinstance(event, dict) else None
    declarations = call.get("secrets", {}) if isinstance(call, dict) else {}
    if isinstance(declarations, dict):
        names = sorted(k.upper() for k in declarations if isinstance(k, str) and NAME.fullmatch(k))
        if names:
            rows.append({"path": path, "scope": "workflow-call-declarations", "environment": "caller-context",
                         "secrets": names, "dynamic_lookup": False, "inherits_secrets": False})
    record("workflow", "workflow-context", {k: v for k, v in data.items() if k not in ("jobs", "on", True)})
    for key, job in sorted(jobs.items(), key=lambda item: str(item[0])):
        if not isinstance(key, str) or not LABEL.fullmatch(key) or not isinstance(job, dict):
            raise InventoryError("unsupported job structure")
        record(key, environment(job.get("environment")), job)
    return rows


def git(root, *args):
    try:
        return subprocess.run(["git", "-C", str(root), "--no-replace-objects", *args],
                              check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0"}).stdout
    except (OSError, subprocess.CalledProcessError):
        raise InventoryError("cannot read committed Git object") from None


def inventory(root):
    sha = git(root, "rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise InventoryError("unsupported commit identifier")
    files = git(root, "ls-tree", "-rz", "--full-tree", sha, "--", ".github/workflows", ".github/actions")
    rows = []
    count = 0
    for entry in files.split(b"\0"):
        if not entry:
            continue
        meta, name = entry.split(b"\t", 1)
        mode, kind, oid = meta.split(b" ")
        path = name.decode("utf-8")
        action = path.startswith(".github/actions/") and Path(path).name in ("action.yml", "action.yaml")
        workflow = path.startswith(".github/workflows/") and Path(path).suffix in (".yml", ".yaml")
        if not (action or workflow):
            continue
        if kind != b"blob" or mode not in (b"100644", b"100755") or not re.fullmatch(r"[A-Za-z0-9_./-]+", path):
            raise InventoryError("unsupported workflow path or mode")
        size = int(git(root, "cat-file", "-s", oid.decode("ascii")))
        if size > MAX_FILE:
            raise InventoryError("workflow exceeds size limit")
        count += 1
        rows.extend(scan_document(git(root, "cat-file", "blob", oid.decode("ascii")), path=path, action=action))
    if not count:
        raise InventoryError("no committed workflow or local action found")
    return {"commit": sha, "files_scanned": count,
            "secret_names": sorted({name for row in rows for name in row["secrets"]}),
            "consumers": sorted(rows, key=lambda row: (row["path"], row["scope"]))}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", nargs="+", type=Path, help="local Git checkout(s); reads committed HEAD only")
    args = parser.parse_args(argv)
    result = {}
    try:
        for root in args.repository:
            label = root.resolve().name
            if not LABEL.fullmatch(label) or label in result:
                raise InventoryError("invalid or duplicate repository label")
            result[label] = inventory(root)
    except (InventoryError, ValueError, UnicodeError, OSError, RecursionError) as exc:
        print("WORKFLOW_SECRET_INVENTORY_BLOCKED: " + (str(exc) if isinstance(exc, InventoryError) else "invalid repository input"), file=sys.stderr)
        return 1
    print(json.dumps({"schema": 1, "mode": "offline-static-references-only", "repositories": result}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
