"""Offline inventory gate for explicit public GitHub Actions artifact producers.

This is a review boundary, not a byte scanner or an access-control mechanism.
No network, secrets, artifact contents, or provider operations are involved.
"""
from collections import Counter
import json
from pathlib import Path
import sys

import yaml


CLASSES = {
    "receipt",
    "synthetic-qa",
    "public-art-transfer",
    "public-source-package",
    "encrypted-locator",
    "legacy-protected-build",
    "legacy-live-capture",
    "legacy-build-record",
    "legacy-review",
}


def files(root):
    workflows = root / ".github/workflows"
    for path in sorted(workflows.iterdir()):
        if path.suffix in {".yml", ".yaml"} and path.is_file():
            yield path
    for path in sorted((root / ".github/actions").rglob("*")):
        if path.name in {"action.yml", "action.yaml"} and path.is_file():
            yield path


def inventory(root):
    result = []
    for path in files(root):
        document = yaml.safe_load(path.read_text())
        if not isinstance(document, dict):
            raise ValueError(f"Invalid workflow/action: {path.name}")
        jobs = document.get("jobs", {})
        if path.name in {"action.yml", "action.yaml"}:
            jobs = {"composite": document.get("runs", {})}
        for job, spec in jobs.items():
            for step in spec.get("steps", []):
                action = str(step.get("uses", "")).lower().split("@", 1)[0]
                if action not in {"actions/upload-artifact", "docker/build-push-action"}:
                    continue
                kind = "upload"
                if action == "docker/build-push-action":
                    # Step-level override, then job, then workflow env. Only
                    # the literal false value is a proven opt-out.
                    env = dict(document.get("env", {}))
                    env.update(spec.get("env", {}))
                    env.update(step.get("env", {}))
                    if str(env.get("DOCKER_BUILD_RECORD_UPLOAD", "")).lower() == "false":
                        continue
                    kind = "docker-build-record"
                result.append({
                    "file": path.relative_to(root).as_posix(),
                    "job": job,
                    "kind": kind,
                    "job_if": spec.get("if"),
                    "environment": spec.get("environment"),
                    "step": step,
                })
    return result


def key(entry):
    # Compare canonical structures, not mapping order or YAML formatting.
    return json.dumps({k: v for k, v in entry.items() if k != "classification"},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def label(entry):
    return f"{entry['file']}:{entry['job']}:{entry['kind']}"


def violations(root, approved):
    errors = []
    for entry in approved:
        if entry.get("classification") not in CLASSES:
            errors.append(f"Invalid classification: {label(entry)}")
    a = Counter(key(x) for x in approved)
    o = Counter(key(x) for x in inventory(root))
    for k in sorted(o.keys() | a.keys()):
        entry = json.loads(k)
        if o[k] > a[k]:
            errors.append(f"Unreviewed or widened public producer: {label(entry)}")
        elif a[k] > o[k]:
            errors.append(f"Stale policy entry: {label(entry)}")
        if a[k] > 1:
            errors.append(f"Duplicate policy entry: {label(entry)}")
    return errors


def main():
    root = Path(__file__).resolve().parents[1]
    approved = json.loads((root / "config/public-artifact-policy.json").read_text())
    errors = violations(root, approved)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    counts = Counter(x["classification"] for x in approved)
    print("PUBLIC_ARTIFACT_POLICY_OK", json.dumps(dict(sorted(counts.items()))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
