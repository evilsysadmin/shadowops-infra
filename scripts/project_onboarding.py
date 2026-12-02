#!/usr/bin/env python3
"""Read-only project onboarding plan. No provider calls or mutations."""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
SLUG = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")
SECRET_NAME = re.compile(r"[A-Z][A-Z0-9_]*_SOURCE_READ_TOKEN\Z")
DATABASE = re.compile(r"shadowops_[a-z][a-z0-9_]*_staging\Z")


class OnboardingError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise OnboardingError(message)


def fields(value, expected):
    require(isinstance(value, dict) and set(value) == set(expected),
            "Invalid descriptor fields")


def matches(pattern, value):
    return isinstance(value, str) and len(value) <= 128 and pattern.fullmatch(value) is not None


def load_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "Duplicate JSON field")
            result[key] = value
        return result
    try:
        raw = path.read_bytes()
        require(len(raw) <= 65536, "Descriptor exceeds size bound")
        return json.loads(raw, object_pairs_hook=unique)
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise OnboardingError("Cannot load project contract") from None


def validate(item, identity):
    fields(item, ("schema_version", "project", "environment", "source",
                  "identity", "frontend", "backend", "persistence"))
    require(type(item["schema_version"]) is int and item["schema_version"] == 1,
            "Unsupported descriptor version")
    require(item["environment"] == "staging", "Only staging onboarding is supported")
    name = item["project"]
    require(matches(SLUG, name), "Invalid project name")
    source = item["source"]
    fields(source, ("repository", "access", "read_secret"))
    require(source["repository"] == "evilsysadmin/" + name, "Source repository must match project")
    require(source["access"] in ("private", "public"), "Invalid source access")
    if source["access"] == "private":
        require(matches(SECRET_NAME, source["read_secret"]), "Private source requires secret name reference")
    else:
        require(source["read_secret"] is None, "Public source must not request a private credential")
    fields(item["identity"], ("audience",))
    audience = item["identity"]["audience"]
    require(matches(SLUG, audience), "Invalid Identity audience")
    frontend = item["frontend"]
    fields(frontend, ("provider", "project", "hostname"))
    require(frontend["provider"] == "cloudflare-pages", "Unsupported frontend")
    require(matches(SLUG, frontend["project"]) and frontend["project"].endswith("-staging"),
            "Dedicated staging Pages project required")
    require(isinstance(frontend["hostname"], str)
            and re.fullmatch(r"staging\.[a-z][a-z0-9-]*\.shadowops\.dpdns\.org", frontend["hostname"]) is not None,
            "Invalid staging hostname")
    try:
        stage = identity["environments"]["staging"]
        consumers = stage["consumers"]
        require(stage["issuer"] == "https://id-staging.shadowops.dpdns.org",
                "Unexpected staging issuer")
        matched = [c for c in consumers if c["audience"] == audience]
        require(len(matched) == 1 and matched[0]["origin"] == "https://" + frontend["hostname"],
                "Identity audience/hostname not registered exactly")
    except (KeyError, TypeError):
        raise OnboardingError("Invalid canonical Identity contract") from None
    backend = item["backend"]
    if backend is not None:
        fields(backend, ("provider", "rollout"))
        require(backend["provider"] == "oci-a1" and backend["rollout"] == "deferred",
                "Backend adapter not available; defer it")
    persistence = item["persistence"]
    if persistence is not None:
        fields(persistence, ("provider", "database", "rollout"))
        require(backend is not None and persistence["provider"] == "mongodb"
                and persistence["rollout"] == "deferred"
                and matches(DATABASE, persistence["database"])
                and persistence["database"] != stage["database"],
                "Dedicated deferred application database required")
    return item


def catalog(root=ROOT):
    identity = load_json(root / "config/identity/platform-contract.json")
    result = {}
    seen = {key: set() for key in ("audience", "hostname", "pages", "database", "read_secret")}
    paths = sorted((root / "config/projects").glob("*.json"))
    require(bool(paths), "No project descriptors found")
    for path in paths:
        item = validate(load_json(path), identity)
        name = item["project"]
        require(path.stem == name and name not in result, "Project filename/identity mismatch")
        resources = {
            "audience": item["identity"]["audience"],
            "hostname": item["frontend"]["hostname"],
            "pages": item["frontend"]["project"],
            "database": item["persistence"]["database"] if item["persistence"] else None,
            "read_secret": item["source"]["read_secret"],
        }
        for kind, value in resources.items():
            if value is not None:
                require(value not in seen[kind], "Duplicate project resource: " + kind)
                seen[kind].add(value)
        result[name] = item
    return result


def plan(project, root=ROOT):
    projects = catalog(root)
    require(project in projects, "Unknown project")
    item = projects[project]
    return {
        "schema_version": 1,
        "mode": "plan-only",
        "live_state": "unverified",
        "project": project,
        "environment": "staging",
        "source": item["source"],
        "identity": item["identity"],
        "frontend": item["frontend"],
        "phases": [
            {"id": "source-preflight", "requires": [], "status": "not-checked"},
            {"id": "identity-preflight", "requires": [], "status": "not-checked"},
            {"id": "pages-dns-preflight", "requires": [], "status": "not-checked"},
            {"id": "identity-provision", "requires": ["identity-preflight"], "status": "not-executed"},
            {"id": "identity-activate", "requires": ["identity-provision"], "status": "not-executed"},
            {"id": "publish-frontend", "requires": ["source-preflight", "identity-activate", "pages-dns-preflight"], "status": "not-executed"},
            {"id": "verify-staging", "requires": ["publish-frontend"], "status": "not-executed"},
        ],
        "deferred": {key: item[key] for key in ("backend", "persistence") if item[key] is not None},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project")
    args = parser.parse_args()
    try:
        print(json.dumps(plan(args.project), indent=2, sort_keys=True))
    except OnboardingError as exc:
        print("ONBOARDING_PLAN_BLOCKED: " + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
