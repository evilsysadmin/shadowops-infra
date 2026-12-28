#!/usr/bin/env python3
"""Offline inventory/impact calculation for the A1 expand phase; never installs."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "config/a1-installed/components.json"
SHA = re.compile(r"[a-f0-9]{40}\Z")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
NAME = re.compile(r"[a-z0-9][a-z0-9.-]{0,95}\Z")
FILE = re.compile(r"[A-Za-z0-9._/-]{1,240}\Z")
MODES = {"0440", "0644", "0700", "0755"}
TARGETS = (
    "/usr/local/sbin/shadowops-", "/usr/local/lib/shadowops/",
    "/usr/local/libexec/cka-lab-staging/", "/etc/shadowops/",
    "/etc/systemd/system/", "/etc/systemd/user/", "/etc/sudoers.d/",
)
SOURCE_ROOTS = ("host/", "scripts/", "config/", "tests/fixtures/a1-runtime-attestation/")
MAX_FILE = 1024 * 1024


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


def json_value(raw):
    try:
        return json.loads(raw, object_pairs_hook=unique)
    except (ValueError, UnicodeError, RecursionError):
        raise Blocked("invalid-json") from None


def fields(value, expected):
    return isinstance(value, dict) and set(value) == set(expected)


def safe_path(value, *, absolute=False):
    return (isinstance(value, str) and FILE.fullmatch(value) and
            value.startswith("/") == absolute and
            str(PurePosixPath(value)) == value and ".." not in PurePosixPath(value).parts and
            "production" not in value.lower())


def source_ok(value):
    return (safe_path(value) and
            (value.startswith(SOURCE_ROOTS) or value.startswith("compose.") and value.endswith(".staging.yaml")))


def target_ok(value):
    return safe_path(value, absolute=True) and value.startswith(TARGETS)


def name_list(value):
    return (isinstance(value, list) and all(isinstance(item, str) and NAME.fullmatch(item) for item in value)
            and len(set(value)) == len(value))


def git(repo, *args):
    result = subprocess.run(["git", "-C", str(repo), "--no-optional-locks", *args],
                            capture_output=True, timeout=30)
    require(result.returncode == 0, "git-evidence-unavailable")
    return result.stdout


def revision(repo, sha):
    require(isinstance(sha, str) and SHA.fullmatch(sha), "invalid-revision")
    require(git(repo, "rev-parse", "--verify", sha + "^{commit}").decode().strip() == sha,
            "revision-not-exact")
    return sha


def tracked(repo, sha, path, *, optional=False):
    require(source_ok(path), "invalid-source-path")
    row = git(repo, "ls-tree", sha, "--", path).decode("ascii").strip()
    if not row and optional:
        return None
    match = re.fullmatch(r"(100644|100755) blob ([a-f0-9]{40})\t" + re.escape(path), row)
    require(match is not None, "source-not-ordinary-tracked-file")
    blob = match.group(2)
    size = int(git(repo, "cat-file", "-s", blob))
    require(0 < size <= MAX_FILE, "source-size-invalid")
    raw = git(repo, "cat-file", "blob", blob)
    require(len(raw) == size, "source-size-changed")
    return raw


def hash_bytes(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def manifest(repo, sha, *, optional=False):
    raw = tracked(repo, sha, MANIFEST, optional=optional)
    if raw is None:
        return None
    value = json_value(raw)
    require(fields(value, ("schema", "environment", "mode", "owner", "components", "installers"))
            and type(value["schema"]) is int and value["schema"] == 1
            and value["environment"] == "staging" and value["mode"] == "inventory-only"
            and value["owner"] == {"uid": 0, "gid": 0}
            and all(type(value["owner"][k]) is int for k in ("uid", "gid")), "invalid-manifest-boundary")
    require(isinstance(value["components"], list) and 0 < len(value["components"]) <= 64,
            "invalid-components")
    components, targets = {}, set()
    for c in value["components"]:
        require(fields(c, ("id", "stage", "services", "depends_on", "files"))
                and isinstance(c["id"], str) and NAME.fullmatch(c["id"])
                and c["id"] not in components and c["stage"] in ("pilot-observe", "inventory-only")
                and name_list(c["services"]) and c["services"] and name_list(c["depends_on"])
                and isinstance(c["files"], list) and 0 < len(c["files"]) <= 256, "invalid-component")
        if c["stage"] == "pilot-observe":
            require(c["id"] == "chronicles-api-wrapper" and c["files"] == [{
                "source": "host/chronicles-api-deploy.py",
                "target": "/usr/local/sbin/shadowops-chronicles-api", "mode": "0755"
            }], "pilot-scope-changed")
        for f in c["files"]:
            require(fields(f, ("source", "target", "mode")) and source_ok(f["source"])
                    and target_ok(f["target"]) and f["mode"] in MODES
                    and f["target"] not in targets, "invalid-file-mapping")
            targets.add(f["target"])
        components[c["id"]] = c
    require(len(targets) <= 512 and "chronicles-api-wrapper" in components, "inventory-limit")
    visited, visiting = set(), set()
    def visit(name):
        require(name in components and name not in visiting, "invalid-component-dependency")
        if name in visited:
            return
        visiting.add(name)
        for dependency in components[name]["depends_on"]:
            visit(dependency)
        visiting.remove(name)
        visited.add(name)
    for name in components:
        visit(name)
    require(isinstance(value["installers"], list), "invalid-installer-inventory")
    listed = set()
    for installer in value["installers"]:
        require(fields(installer, ("source", "component", "scope"))
                and source_ok(installer["source"]) and installer["source"].startswith("host/install-")
                and installer["source"] not in listed
                and (installer["component"] is None or installer["component"] in components)
                and isinstance(installer["scope"], str) and 0 < len(installer["scope"]) <= 180,
                "invalid-installer-entry")
        tracked(repo, sha, installer["source"])
        listed.add(installer["source"])
    actual = {name for name in git(repo, "ls-tree", "-r", "--name-only", sha, "--", "host").decode().splitlines()
              if name.startswith("host/install-")}
    require(listed == actual, "installer-inventory-incomplete")
    return value


def compile_plan(repo, sha, spec):
    result = {}
    for c in spec["components"]:
        files = []
        for f in c["files"]:
            raw = tracked(repo, sha, f["source"])
            files.append({**f, "digest": hash_bytes(raw), **spec["owner"]})
        result[c["id"]] = {**c, "files": files}
    return result


def compare(repo, base, head):
    base, head = revision(repo, base), revision(repo, head)
    current = manifest(repo, head)
    prior = manifest(repo, base, optional=True)
    desired = compile_plan(repo, head, current)
    # First adoption compares the newly inventoried sources with the base
    # bytes; adding the manifest itself must not pretend to be a host change.
    if prior is None:
        prior = current
    old_specs = {c["id"]: c for c in prior["components"]}
    current_specs = {c["id"]: c for c in current["components"]}
    changed, policy = set(), set()
    for name in set(old_specs) | set(current_specs):
        if old_specs.get(name) != current_specs.get(name):
            policy.add(name)
            changed.add(name)
        if name not in desired:
            continue
        for f in desired[name]["files"]:
            old = tracked(repo, base, f["source"], optional=True)
            if old is None or hash_bytes(old) != f["digest"]:
                changed.add(name)
    if prior["installers"] != current["installers"]:
        policy.add("installer-inventory")
    for installer in current["installers"]:
        old = tracked(repo, base, installer["source"], optional=True)
        new = tracked(repo, head, installer["source"])
        if old is None or hash_bytes(old) != hash_bytes(new):
            policy.add("installer-inventory")
            if installer["component"] is not None:
                changed.add(installer["component"])
    # Component dependents are affected even when their own bytes are intact.
    affected = set(changed)
    while True:
        extra = {name for name, c in current_specs.items() if affected.intersection(c["depends_on"])}
        if extra <= affected:
            break
        affected |= extra
    services = sorted({s for name in affected for c in (current_specs.get(name), old_specs.get(name))
                       if c for s in c["services"]})
    return {"schema": 1, "environment": "staging", "mode": "advisory-only",
            "source": head, "component_count": len(desired),
            "file_count": sum(len(c["files"]) for c in desired.values()),
            "installer_count": len(current["installers"]),
            "install_required": sorted(changed), "policy_review": sorted(policy),
            "affected_components": sorted(affected), "affected_services": services,
            "mutation_authorized": False}


def compare_wrapper(repo, sha, observed):
    """Reuse the fixed existing OCI wrapper verdict; no arbitrary host paths."""
    spec = manifest(repo, revision(repo, sha))
    wrapper = compile_plan(repo, sha, spec)["chronicles-api-wrapper"]["files"][0]
    require(fields(observed, ("component", "expected_digest", "verdict"))
            and observed["component"] == "chronicles-api-wrapper"
            and observed["expected_digest"] == wrapper["digest"]
            and observed["verdict"] in ("CURRENT", "OUTDATED", "MISSING", "UNSAFE"),
            "invalid-wrapper-observation")
    return {"component": "chronicles-api-wrapper", "expected_digest": wrapper["digest"],
            "status": observed["verdict"].lower(), "ready": observed["verdict"] == "CURRENT",
            "mutation_authorized": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    args = parser.parse_args(argv)
    try:
        report = compare(ROOT, args.base, args.head)
        print("A1_COMPONENT_IMPACT " + json.dumps(report, sort_keys=True, separators=(",", ":")))
        for component in report["install_required"]:
            print("A1_INSTALL_REQUIRED component=" + component)
        return 0
    except (Blocked, OSError, UnicodeError, ValueError, TypeError, subprocess.SubprocessError):
        print("A1_COMPONENT_MANIFEST_BLOCKED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
