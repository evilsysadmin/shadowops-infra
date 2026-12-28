#!/usr/bin/env python3
"""Read-only, conservative service impact; never authorizes a deployment."""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import subprocess

import yaml

import a1_component_manifest as inventory


def impact(repo, base, head, service, workflow):
    """False only for a complete exact comparison and an unaffected service."""
    inventory.revision(repo, base)
    inventory.revision(repo, head)
    inventory.git(repo, "merge-base", "--is-ancestor", base, head)
    if inventory.git(repo, "rev-parse", "HEAD").decode().strip() != head:
        raise inventory.Blocked("checkout-mismatch")
    # Require both manifests; an initial/adopted inventory is not proof of no impact.
    old, new = inventory.manifest(repo, base), inventory.manifest(repo, head)
    for spec in (old, new):
        if not any(service in c["services"] for c in spec["components"]):
            raise inventory.Blocked("unknown-service")
    plan = inventory.compare(repo, base, head)
    if service in plan["affected_services"]:
        return True
    # The existing workflow's reviewed PR path coverage is the second boundary:
    # scripts/tests/CI dependencies are not necessarily installed host files.
    if not re.fullmatch(r"\.github/workflows/[A-Za-z0-9._-]+\.ya?ml", workflow):
        raise inventory.Blocked("workflow-path")
    mode = inventory.git(repo, "ls-tree", head, "--", workflow).decode().strip()
    if not re.fullmatch(r"100(?:644|755) blob [a-f0-9]{40}\t" + re.escape(workflow), mode):
        raise inventory.Blocked("workflow-not-tracked")
    content = inventory.git(repo, "show", head + ":" + workflow)
    events = yaml.load(content, Loader=yaml.BaseLoader)["on"]
    patterns = events["pull_request"]["paths"]
    if not isinstance(patterns, list) or not patterns:
        raise inventory.Blocked("unreviewed-path-coverage")
    # Deliberately only support literal paths and GitHub's single-directory *
    # syntax for now. Unsupported patterns must keep the original full workflow.
    if any(not isinstance(p, str) or not re.fullmatch(r"[A-Za-z0-9_./*-]+", p)
           or "**" in p for p in patterns):
        raise inventory.Blocked("unsupported-path-coverage")
    protected = {workflow, "scripts/a1_service_work_plan.py", inventory.MANIFEST,
                 "scripts/a1_component_manifest.py"}
    changed = inventory.git(repo, "diff", "--no-renames", "--name-only", "-z", base, head)
    for path in changed.decode("utf-8").split("\0"):
        if not path:
            continue
        if path in protected or any(re.fullmatch(re.escape(p).replace(r"\*", "[^/]*"), path)
                                    for p in patterns):
            return True
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("base", "head", "service", "workflow"):
        parser.add_argument("--" + argument, required=True)
    args = parser.parse_args()
    try:
        # Unknown is a conservative result, not a workflow failure or a no-op.
        result = impact(inventory.ROOT, args.base, args.head, args.service, args.workflow)
        print("true" if result else "false")
    except (ValueError, KeyError, TypeError, OSError, UnicodeError, yaml.YAMLError,
            subprocess.SubprocessError):
        print("unknown")


if __name__ == "__main__":
    main()
