#!/usr/bin/env python3
"""Read-only project onboarding plan. No provider calls or mutations."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import sys
import project_staging_protection as protection

import project_pages_inventory as pages
import project_pages_provision as provision
import project_release_admission as releases

ROOT = Path(__file__).resolve().parents[1]
SLUG = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")
SECRET_NAME = re.compile(r"[A-Z][A-Z0-9_]*_SOURCE_READ_TOKEN\Z")
PROTECTED_WEB_STEPS = releases.PROTECTED_WEB_STEPS
DATABASE = re.compile(r"shadowops_[a-z][a-z0-9_]*_staging\Z")
# Opt-in for the shared Pages/deny-all holding/domain phases without any
# release profile: a locked staging hostname, never publication authority.
LOCKED_DOMAIN = "locked-holding-v1"
# Pages-published protected web and private-R2 web profiles. Vite has
# offline candidate admission only; a reviewed delivery adapter is still
# required before any registered project can publish it.
RELEASE_PROFILES = ("protected-web-v1", "private-r2-godot-v1", "private-r2-vite-v1")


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
    required = ("schema_version", "project", "environment", "source",
                "identity", "frontend", "backend", "persistence")
    optional = tuple(key for key in ("release", "staging_domain") if isinstance(item, dict) and key in item)
    fields(item, required + optional)
    # A private frontend can retain the existing shared-token, deny-only
    # domain onboarding contract while its separate release is prepared.
    # Never let a Pages-published or another legacy profile acquire this path.
    require(len(optional) <= 1 or (item.get("project") == "tactics-of-matthias"
            and isinstance(item.get("release"), dict)
            and item["release"].get("profile") == "private-r2-vite-v1"
            and item.get("staging_domain") == LOCKED_DOMAIN),
            "Release profile already includes the staging domain phases")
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
        relay = backend.get("relay") if isinstance(backend, dict) else None
        fields(backend, ("provider", "rollout") + (("relay",) if relay is not None else ()))
        require(backend["provider"] == "oci-a1" and backend["rollout"] == "deferred",
                "Backend adapter not available; defer it")
        if relay is not None:
            # Declaration only. Actual origin, runtime credentials, readiness
            # and first publication require separate reviewed live admission.
            fields(relay, ("profile", "origin"))
            require(name == "tactics-of-matthias" and audience == "tactics"
                    and item.get("release", {}).get("profile") == "private-r2-vite-v1"
                    and relay["profile"] == "tactics-runs-v1"
                    and relay["origin"] == "https://tactics-api-staging.shadowops.dpdns.org",
                    "Unreviewed private API relay")
    persistence = item["persistence"]
    if persistence is not None:
        fields(persistence, ("provider", "database", "rollout"))
        require(backend is not None and persistence["provider"] == "mongodb"
                and persistence["rollout"] == "deferred"
                and matches(DATABASE, persistence["database"])
                and persistence["database"] != stage["database"],
                "Dedicated deferred application database required")
    if "release" in item:
        config = item["release"]
        fields(config, ("profile", "max_zip"))
        require(config["profile"] in RELEASE_PROFILES, "Unsupported release profile")
        require(type(config["max_zip"]) is int and 0 < config["max_zip"] <= 50 * 1024 * 1024,
                "Invalid release artifact budget")
        _release_policy(item)
    if "staging_domain" in item:
        require(item["staging_domain"] == LOCKED_DOMAIN, "Unsupported staging domain profile")
    return item


def locked_domain_eligible(item):
    """Pages project, deny-all holding shell and domain only; never publication."""
    return isinstance(item, dict) and (item.get("release", {}).get("profile") in RELEASE_PROFILES
                                       or item.get("staging_domain") == LOCKED_DOMAIN)


def _release_policy(item):
    require("release" in item, "Project release profile not configured")
    try:
        return releases.profile_policy(
            item["release"]["profile"], item["source"]["repository"],
            item["frontend"]["project"], item["release"]["max_zip"],
        )
    except releases.AdmissionError as exc:
        raise OnboardingError("Invalid project release policy") from exc


def release_catalog(root=ROOT):
    """Metadata-only registrations, independent of environment activation.

    Staging descriptors remain authoritative for their own release profiles.
    Additional source-only registrations cannot grant deployment authority.
    """
    return _release_catalog(catalog(root), root)


def _release_catalog(projects, root):
    result = {
        name: (_release_policy(item), item["source"]["access"] == "private")
        for name, item in projects.items() if "release" in item
    }
    prefixes = {policy.artifact_prefix for policy, _ in result.values()}
    require(len(prefixes) == len(result), "Duplicate release artifact namespace")
    for path in sorted((root / "config/release-sources").glob("*.json")):
        item = load_json(path)
        fields(item, ("schema_version", "project", "profile", "artifact_namespace", "max_zip"))
        require(type(item["schema_version"]) is int and item["schema_version"] == 1,
                "Unsupported release source descriptor version")
        name = item["project"]
        require(matches(SLUG, name) and path.stem == name and name not in projects
                and name not in result, "Duplicate or invalid release source identity")
        require(matches(SLUG, item["artifact_namespace"]), "Invalid release artifact namespace")
        try:
            policy = releases.profile_policy(item["profile"], "evilsysadmin/" + name,
                                             item["artifact_namespace"], item["max_zip"])
        except releases.AdmissionError as exc:
            raise OnboardingError("Invalid source-only release policy") from exc
        require(policy.artifact_prefix not in prefixes, "Duplicate release artifact namespace")
        prefixes.add(policy.artifact_prefix)
        # Source-only registrations always require an explicitly supplied read token.
        result[name] = (policy, True)
    return result


def fleet_release_catalog(root=ROOT):
    """Releases the fleet observer compares with canonical Pages metadata.

    private-r2-godot-v1 builds never ship as Pages deployments; their own
    release step observes them, as Pawn Action's does.
    """
    projects = catalog(root)
    return {name: entry for name, entry in release_catalog(root).items()
            if projects.get(name, {}).get("release", {}).get("profile") not in
               ("private-r2-godot-v1", "private-r2-vite-v1")}


def release_registration(project, root=ROOT):
    registered = release_catalog(root)
    require(project in registered, "Unknown or unconfigured release project")
    return registered[project]


def release_policy(project, root=ROOT):
    return release_registration(project, root)[0]


def admit_project_release(project, *, reader, expected_sha, root=ROOT):
    """Strict metadata admission only. Does not verify ZIP bytes or deploy."""
    policy = release_policy(project, root)
    return releases.admit(reader, expected_sha, policy)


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
    return _plan(project, projects[project])


def _plan(project, item):
    return {
        "schema_version": 1,
        "mode": "plan-only",
        "live_state": "unverified",
        "project": project,
        "environment": "staging",
        "source": item["source"],
        "identity": item["identity"],
        "frontend": item["frontend"],
        **({"release": item["release"]} if "release" in item else {}),
        **({"staging_domain": item["staging_domain"]} if "staging_domain" in item else {}),
        "phases": [
            {"id": "source-preflight", "requires": [], "status": "not-checked"},
            {"id": "identity-preflight", "requires": [], "status": "not-checked"},
            {"id": "pages-dns-preflight", "requires": [], "status": "not-checked"},
            {"id": "identity-provision", "requires": ["identity-preflight"], "status": "not-executed"},
            {"id": "identity-activate", "requires": ["identity-provision"], "status": "not-executed"},
            {"id": "publish-frontend", "requires": ["source-preflight", "identity-activate", "pages-dns-preflight"], "status": "not-executed" if item.get("release", {}).get("profile") == "protected-web-v1" else "blocked-specialized-delivery"},
            {"id": "verify-staging", "requires": ["publish-frontend"], "status": "not-executed"},
        ],
        "deferred": {key: item[key] for key in ("backend", "persistence") if item[key] is not None},
    }

 
SHARED_ONBOARDING_SECRET = "SHADOWOPS_STAGING_ONBOARDING_TOKEN"

def project_pages_credentials(project, *, shared=False):
    require(matches(SLUG, project) and len(project) <= 45, "Invalid project credential identity")
    if shared:
        return {"onboarding": SHARED_ONBOARDING_SECRET}
    prefix = "SHADOWOPS_" + project.upper().replace("-", "_") + "_PAGES_"
    return {purpose.lower(): prefix + purpose + "_TOKEN" for purpose in ("DEPLOY", "PROVISION")}


def onboarding_credential_name(project, phase, *, root=ROOT):
    """Only registered locked-domain projects use the common onboarding writer.

    No fallback, no use by gameplay publication or Identity activation.
    """
    require(phase in ("create", "deploy", "provision"), "Invalid onboarding credential phase")
    item = catalog(root).get(project)
    require(item is not None and project not in ("pawn-action", "tactical-shadowops")
            and locked_domain_eligible(item), "No reviewed registered adapter for this project")
    if item.get("staging_domain") == LOCKED_DOMAIN:
        return SHARED_ONBOARDING_SECRET
    return "CLOUDFLARE_API_TOKEN" if phase == "create" else project_pages_credentials(project)[phase]


def locked_operator_commands(project):
    require(matches(SLUG, project) and len(project) <= 45, "Invalid project credential identity")
    prefix = "make onboard-game PROJECT=" + project + " MODE="
    return {"apply": prefix + "apply", "credentials": prefix + "credentials",
            "verify": prefix + "verify", "resume": prefix + "resume REQUEST_ID=PRINTED_REQUEST_ID"}


def scaffold(project, *, access="private", profile="protected-web-v1", host_slug=None, root=ROOT):
    """Propose a new frontend-only staging descriptor and Identity registration.

    Never write files, request credentials, activate consumers or provision Pages.
    Defaults are deliberately deterministic; reviewed registration remains separate.
    """
    require(matches(SLUG, project) and len(project) <= 45,
            "Invalid scaffold project slug")
    require(access in ("private", "public"), "Invalid scaffold source access")
    require(profile in ("protected-web-v1", LOCKED_DOMAIN), "Unsupported scaffold profile")
    host_slug = project if host_slug is None else host_slug
    require(matches(SLUG, host_slug) and len(host_slug) <= 45, "Invalid scaffold hostname slug")
    projects = catalog(root)
    registered = _release_catalog(projects, root)
    require(project not in projects and project not in registered,
            "Project already registered; use existing onboarding plan")
    identity = load_json(root / "config/identity/platform-contract.json")
    frontend = {"provider": "cloudflare-pages", "project": host_slug + "-staging",
                "hostname": "staging." + host_slug + ".shadowops.dpdns.org"}
    consumer = {"audience": host_slug, "origin": "https://" + frontend["hostname"],
                "status": "explicit-opt-in-required-not-activated"}
    # This is a deterministic configuration identifier, not a credential.
    # No environment variables or secret providers are accessed by scaffold.
    source_reference_name = project.upper().replace("-", "_") + "_SOURCE_READ_TOKEN" if access == "private" else None
    descriptor = {"schema_version": 1, "project": project, "environment": "staging",
                  "source": {"repository": "evilsysadmin/" + project,
                             "access": access, "read_secret": source_reference_name},
                  "identity": {"audience": host_slug}, "frontend": frontend,
                  "backend": None, "persistence": None,
                  **({"staging_domain": LOCKED_DOMAIN} if profile == LOCKED_DOMAIN else
                     {"release": {"profile": "protected-web-v1", "max_zip": 30 * 1024 * 1024}})}
    for other in projects.values():
        require(other["frontend"]["project"] != frontend["project"]
                and other["frontend"]["hostname"] != frontend["hostname"]
                and other["identity"]["audience"] != host_slug
                and (source_reference_name is None or other["source"]["read_secret"] != source_reference_name),
                "Scaffold collides with existing project resources")
    try:
        consumers = identity["environments"]["staging"]["consumers"]
        require(isinstance(consumers, list), "Invalid staging consumer registry")
        matches_existing = [c for c in consumers if c["audience"] == host_slug
                            or c["origin"] == consumer["origin"]]
        require(not matches_existing, "Scaffold collides with existing Identity registration")
        consumers.append(consumer)
    except (KeyError, TypeError):
        raise OnboardingError("Invalid canonical Identity contract") from None
    validate(descriptor, identity)
    if profile == LOCKED_DOMAIN:
        # Even without a release contract, reserve the prospective Pages namespace.
        require(all(existing.artifact_prefix != frontend["project"] + "-"
                    for existing, _ in registered.values()), "Scaffold collides with release namespace")
        return {"schema_version": 1, "mode": "scaffold-only", "project": project,
                "descriptor_path": "config/projects/" + project + ".json",
                "descriptor": descriptor,
                "identity_proposal": {"path": "config/identity/platform-contract.json",
                                      "environment": "staging", "consumer": consumer},
                "persistence_proposal": {"path": "config/identity/a1-persistence-registry.json",
                                         "audience": host_slug, "entry": {"mode": "unclassified"}},
                "source_contract": {"repository": descriptor["source"]["repository"],
                                    "admission": "main-observed-not-admitted"},
                "credential_profile": "shared-onboarding-v1",
                "operator_commands": locked_operator_commands(project),
                "remaining": ["review-and-register-descriptor", "review-and-register-identity-consumer",
                              "review-and-register-unclassified-persistence",
                              "verify-common-onboarding-credential", "verify-deny-only-holding-and-dns"],
                "publication_authorized": False, "deployment": "not-executed"}
    policy = _release_policy(descriptor)
    require(all(existing.artifact_prefix != policy.artifact_prefix
                for existing, _ in registered.values()), "Scaffold collides with release namespace")
    return {"schema_version": 1, "mode": "scaffold-only", "project": project,
            "descriptor_path": "config/projects/" + project + ".json",
            "descriptor": descriptor,
            "identity_proposal": {"path": "config/identity/platform-contract.json",
                                  "environment": "staging", "consumer": consumer},
            "persistence_proposal": {"path": "config/identity/a1-persistence-registry.json",
                                     "audience": host_slug, "entry": {"mode": "unclassified"}},
            "source_contract": {"repository": policy.repository, "workflow": policy.workflow,
                                "artifact_prefix": policy.artifact_prefix,
                                "required_jobs": [{"name": name, "steps": sorted(steps)}
                                                  for name, steps in policy.jobs]},
            "remaining": ["review-and-register-descriptor", "review-and-register-identity-consumer",
                          "review-and-register-unclassified-persistence",
                          "verify-source-ci-and-read-access", "review-protected-package-and-worker-adapter",
                          "verify-pages-dns-and-identity", "authorize-and-verify-staging-publication"],
            "publication_authorized": False, "deployment": "not-executed"}


def fleet_plan(root=ROOT):
    """Validate all descriptors and release namespaces in one offline pass."""
    projects = catalog(root)
    registered = _release_catalog(projects, root)
    return {
        "schema_version": 1,
        "mode": "plan-only",
        "live_state": "unverified",
        "projects": [_plan(name, projects[name]) for name in sorted(projects)],
        "source_only": [
            {"project": name, "repository": registered[name][0].repository,
             "workflow": registered[name][0].workflow,
             "artifact_prefix": registered[name][0].artifact_prefix,
             "staging": "not-registered", "deployment": "not-authorized"}
            for name in sorted(set(registered) - set(projects))
        ],
    }


def release_inventory(project, *, reader, root=ROOT):
    """Observe exact-main CI readiness; never dispatch or admit an artifact."""
    projects = catalog(root)
    require(project in projects, "Unknown project")
    source = projects[project]["source"]["repository"]
    prefix = "/repos/" + source
    def blocked(reason):
        return {"project": project, "phase": "source-preflight",
                "status": "blocked", "reason": reason, "deployment": "not-verified"}
    try:
        main = reader.get(prefix + "/commits/main")
        sha = main.get("sha") if isinstance(main, dict) else None
        if not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{40}", sha):
            return blocked("main-unverified")
        query = "?head_sha=" + sha + "&branch=main&event=push&per_page=50"
        result = reader.get(prefix + "/actions/runs" + query)
        runs = result.get("workflow_runs") if isinstance(result, dict) else None
        if not isinstance(runs, list):
            return blocked("ci-inventory-unverified")
        # Discovery only: a green push is not an admitted release candidate.
        matches = [r for r in runs if isinstance(r, dict)
                   and r.get("head_sha") == sha and r.get("head_branch") == "main"
                   and r.get("event") == "push"]
        current = reader.get(prefix + "/commits/main")
        if not isinstance(current, dict) or current.get("sha") != sha:
            return blocked("main-advanced")
        status = "green-push-observed" if any(
            r.get("status") == "completed" and r.get("conclusion") == "success"
            for r in matches) else "awaiting-green-push"
        return {"project": project, "phase": "source-preflight", "status": status,
                "source_sha": sha, "admission": "not-checked", "deployment": "not-verified"}
    except (OSError, ValueError, TypeError):
        return blocked("source-evidence-unavailable")


def pages_preflight(project, *, client, root=ROOT):
    projects = catalog(root)
    require(project in projects, "Unknown project")
    frontend = projects[project]["frontend"]
    try:
        inventory = pages.inspect(client, project_name=frontend["project"],
                                  hostname=frontend["hostname"])
    except pages.InventoryError:
        return {"project": project, "phase": "pages-dns-preflight",
                "status": "blocked", "reason": "inventory-unverified",
                "deployment": "not-verified"}
    states = [inventory[key] for key in ("project", "domain", "dns")]
    status = ("absent" if all(s == "absent" for s in states) else
              "present" if all(s == "present" for s in states) else "partial")
    return {"project": project, "phase": "pages-dns-preflight",
            "status": status, "inventory": inventory,
            "deployment": "not-verified"}


def public_reachability(project, *, root=ROOT, resolve=socket.getaddrinfo,
                        reader=protection.read_public):
    """Observe canonical DNS and HTTPS from this runner, not playable/authenticated readiness."""
    item = catalog(root).get(project)
    require(item is not None, "Unknown staging project")
    hostname = item["frontend"]["hostname"]
    result = {"project": project, "hostname": hostname, "dns": "unverified",
              "https": "unverified", "http_status": None,
              "authenticated_access": "not-verified", "deployment": "not-verified"}
    try:
        if not resolve(hostname, 443, type=socket.SOCK_STREAM):
            return dict(result, status="blocked", reason="dns-unavailable")
    except OSError:
        return dict(result, status="blocked", reason="dns-unavailable")
    result["dns"] = "resolved"
    try:
        code, _ = reader("https://" + hostname + "/", body=False)
        if type(code) is not int or not 100 <= code <= 599:
            return dict(result, status="blocked", reason="invalid-http-response")
    except (protection.ProtectionError, OSError):
        return dict(result, status="blocked", reason="https-unavailable")
    # 401/403/503 can prove transport reachability but not usable gameplay.
    return dict(result, status="observed", https="response-observed", http_status=code)


def pages_policy_observation(snapshot):
    """Only policy fields, never provider bindings, secrets or raw configuration."""
    configs = snapshot.get("deployment_configs") or {}
    return {mode: {"fail_open": (configs.get(mode) or {}).get("fail_open"),
                   "compatibility_flags": sorted(set((configs.get(mode) or {}).get("compatibility_flags") or []))}
            for mode in ("production", "preview")}


def _pin_pages_plan(result, descriptor, account):
    if not isinstance(account, str) or not pages.ACCOUNT_PATTERN.fullmatch(account):
        raise pages.InventoryError("Invalid account for reviewed plan")
    material = {"schema": 1, "account": account.lower(), "descriptor": descriptor, "plan": result}
    raw = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return dict(result, review_digest="sha256:" + hashlib.sha256(raw).hexdigest())


def pages_provision_plan(project, *, client, root=ROOT):
    """Observe ownership and propose project-only changes; never authorize writes."""
    descriptor = catalog(root).get(project)
    require(descriptor is not None, "Unknown staging project")
    require(locked_domain_eligible(descriptor), "Unsupported staging publication profile")
    frontend = descriptor["frontend"]
    target = frontend["project"]
    result = {"project": project, "environment": "staging", "pages_project": target,
              "hostname": frontend["hostname"], "mode": "plan-only",
              "publication_authorized": False, "mutation_authorized": False,
              "identity_activation": "not-executed", "deployment": "not-verified"}
    try:
        inventory, snapshot = pages._inspect(client, project_name=target,
                                            hostname=frontend["hostname"])
        states = tuple(inventory[key] for key in ("project", "domain", "dns"))
        if states == ("absent", "absent", "absent"):
            return _pin_pages_plan(dict(result, status="review-first-activation", inventory=inventory,
                        actions=["create-dedicated-pages-project", "enforce-pages-policy"],
                        policy={"fail_open": False, "required_flag": "global_fetch_strictly_public"}),
                        descriptor, client.account)
        if states == ("present", "absent", "absent"):
            pages.require_empty_deployments(client, project_name=target, snapshot=snapshot)
            settings, needs_patch = provision.policy_settings(snapshot, error=pages.InventoryError)
            return _pin_pages_plan(dict(result, status="review-empty-policy-repair" if needs_patch else "empty-converged",
                        inventory=inventory, actions=["enforce-pages-policy"] if needs_patch else [],
                        observed_deployment_configs=pages_policy_observation(snapshot),
                        desired_deployment_configs=settings), descriptor, client.account)
        if states != ("present", "present", "present"):
            return dict(result, status="blocked", reason="partial-ownership",
                        inventory=inventory, actions=[])
        settings, needs_patch = provision.policy_settings(snapshot, error=pages.InventoryError)
        return _pin_pages_plan(dict(result, status="review-policy-repair" if needs_patch else "converged",
                    inventory=inventory, actions=["enforce-pages-policy"] if needs_patch else [],
                    observed_deployment_configs=pages_policy_observation(snapshot),
                    desired_deployment_configs=settings), descriptor, client.account)
    except pages.InventoryError:
        return dict(result, status="blocked", reason="inventory-or-policy-unverified", actions=[])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", nargs="?")
    operation = parser.add_mutually_exclusive_group()
    operation.add_argument("--catalog", action="store_true", help="Offline validated plan for every registered project")
    operation.add_argument("--scaffold", action="store_true", help="Propose new staging configuration without writing")
    parser.add_argument("--source-access", choices=("private", "public"), help="Source access for --scaffold (default private)")
    parser.add_argument("--profile", choices=("protected-web-v1", LOCKED_DOMAIN), help="Scaffold profile")
    parser.add_argument("--host-slug", help="Scaffold hostname, Pages and audience slug")
    operation.add_argument("--check-public", action="store_true", help="Read-only DNS and HTTPS reachability from this workstation")
    operation.add_argument("--inspect-pages", action="store_true", help="Read-only live Cloudflare inventory")
    operation.add_argument("--plan-pages-provision", action="store_true",
                           help="Read-only project policy and provisioning plan (dedicated inventory token)")
    operation.add_argument("--admit-release", metavar="SHA", help="Read-only strict exact-main metadata admission")
    operation.add_argument("--admit-current-release", action="store_true", help="Read-only strict current-main metadata admission")
    args = parser.parse_args()
    if any(v is not None for v in (args.source_access, args.profile, args.host_slug)) and not args.scaffold:
        parser.error("Scaffold options require --scaffold")
    if args.catalog and args.project is not None:
        parser.error("--catalog cannot be combined with a project")
    if not args.catalog and args.project is None:
        parser.error("project is required unless --catalog is used")
    try:
        if args.scaffold:
            print(json.dumps(scaffold(args.project, access=args.source_access or "private",
                                     profile=args.profile or "protected-web-v1", host_slug=args.host_slug),
                             indent=2, sort_keys=True))
            return 0
        if args.catalog:
            print(json.dumps(fleet_plan(), indent=2, sort_keys=True))
            return 0
        if args.admit_release is not None or args.admit_current_release:
            policy, token_required = release_registration(args.project)
            reader = releases.GithubEvidenceReader(
                policy, os.environ.get("GH_TOKEN", ""), private=token_required,
            )
            sha = releases.current_sha(reader, policy) if args.admit_current_release else args.admit_release
            proof = releases.admit(reader, sha, policy)
            print(json.dumps({"project": args.project, "admission": "metadata-only",
                              "archive": "not-verified", "deployment": "not-verified",
                              "proof": proof}, indent=2, sort_keys=True))
            return 0
        if args.plan_pages_provision:
            plan(args.project)
            client = pages.CloudflareClient({
                "CLOUDFLARE_ACCOUNT_ID": os.environ.get("CLOUDFLARE_ACCOUNT_ID", ""),
                "CLOUDFLARE_API_TOKEN": os.environ.get("CLOUDFLARE_INVENTORY_READ_TOKEN", ""),
            })
            result = pages_provision_plan(args.project, client=client)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1 if result["status"] == "blocked" else 0
        if args.check_public:
            result = public_reachability(args.project)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1 if result["status"] == "blocked" else 0
        if args.inspect_pages:
            plan(args.project)
            result = pages_preflight(args.project, client=pages.CloudflareClient(os.environ))
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1 if result["status"] == "blocked" else 0
        print(json.dumps(plan(args.project), indent=2, sort_keys=True))
    except pages.InventoryError:
        print('ONBOARDING_PREFLIGHT_BLOCKED: inventory credential unavailable', file=sys.stderr)
        return 1
    except releases.AdmissionError as exc:
        print("ONBOARDING_RELEASE_BLOCKED: " + str(exc), file=sys.stderr)
        return 1
    except OnboardingError as exc:
        print("ONBOARDING_PLAN_BLOCKED: " + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
