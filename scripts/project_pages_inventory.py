#!/usr/bin/env python3
"""Shared read-only Pages/DNS inventory; generic entry points remain staging-only."""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Mapping

API = "https://api.cloudflare.com/client/v4"
ACCOUNT_PATTERN = re.compile(r"[a-fA-F0-9]{32}\Z")
ZONE = "shadowops.dpdns.org"
BAD_STATUSES = {"blocked", "deactivated", "error"}


class InventoryError(ValueError):
    pass


class CloudflareClient:
    def __init__(self, env: Mapping[str, str]):
        account = env.get("CLOUDFLARE_ACCOUNT_ID", "").strip()
        token = env.get("CLOUDFLARE_API_TOKEN", "").strip()
        if not ACCOUNT_PATTERN.fullmatch(account):
            raise InventoryError("Missing or invalid Cloudflare account ID")
        if not token:
            raise InventoryError("Missing Cloudflare inventory credential")
        self.account = account
        self._token = token

    def get(self, path: str):
        if not path.startswith("/") or ".." in path or "://" in path:
            raise InventoryError("Unsafe Cloudflare read path")
        req = urllib.request.Request(
            API + path,
            method="GET",
            headers={
                "Authorization": "Bearer " + self._token,
                "Accept": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as response:
                status, raw = response.status, response.read(2_000_001)
        except urllib.error.HTTPError as exc:
            status, raw = exc.code, exc.read(2_000_001)
        except urllib.error.URLError:
            raise InventoryError("Cloudflare inventory unavailable") from None
        if len(raw) > 2_000_000:
            raise InventoryError("Cloudflare inventory response exceeds limit")
        if status == 404:
            return None
        if status != 200:
            raise InventoryError("Cloudflare GET failed (HTTP " + str(status) + ")")
        try:
            data = json.loads(raw)
        except (ValueError, UnicodeError):
            raise InventoryError("Invalid Cloudflare inventory JSON") from None
        if not isinstance(data, dict) or data.get("success") is not True:
            raise InventoryError("Cloudflare inventory request was rejected")
        return data.get("result")


def _inspect(client, *, project_name, hostname):
    """Classify exact staging identity and retain the same project snapshot."""
    if (not isinstance(project_name, str) or not re.fullmatch(r"[a-z][a-z0-9-]*-staging", project_name)
            or not isinstance(hostname, str) or not re.fullmatch(r"staging\.[a-z][a-z0-9-]*\.shadowops\.dpdns\.org", hostname)):
        raise InventoryError("Invalid staging resource identity")
    return _inspect_owned(client, project_name=project_name, hostname=hostname, dns_label="staging")


def inspect_bridgesquad_production(client) -> dict[str, str]:
    """Fixed legacy production identity; not a generic production entry point."""
    inventory, _ = _inspect_owned(
        client, project_name="bridgesquad-production",
        hostname="bridgesquad.shadowops.dpdns.org", dns_label="Bridge Squad",
    )
    return inventory


def _inspect_owned(client, *, project_name, hostname, dns_label):
    """Common ownership checks, called only after the entry point selects identity."""
    alias_pattern = re.compile(re.escape(project_name) + r"(?:-[a-z0-9]+)?\.pages\.dev\Z")
    account = client.account
    query = urllib.parse.urlencode({"name": ZONE, "account.id": account})
    zones = client.get("/zones?" + query)
    if not isinstance(zones, list):
        raise InventoryError("Cannot resolve Cloudflare DNS zone")
    matches = [z for z in zones if isinstance(z, dict) and z.get("name") == ZONE]
    if len(matches) != 1 or not isinstance(matches[0].get("id"), str):
        raise InventoryError("Missing or ambiguous managed DNS zone")
    zone = matches[0]["id"]

    project_path = "/accounts/" + account + "/pages/projects/" + project_name
    project = client.get(project_path)
    alias = None
    if project is not None:
        if not isinstance(project, dict) or project.get("name") != project_name:
            raise InventoryError("Foreign Pages project identity")
        if project.get("production_branch") != "main" or project.get("source"):
            raise InventoryError("Foreign Pages source integration or branch")
        alias = project.get("subdomain")
        if not isinstance(alias, str) or not alias_pattern.fullmatch(alias):
            raise InventoryError("Unexpected Pages alias")
        domains = project.get("domains") or []
        if not isinstance(domains, list) or any(
            not isinstance(name, str) or name not in {hostname, alias}
            for name in domains
        ):
            raise InventoryError("Pages project has foreign custom domains")

    domain_path = project_path + "/domains/" + urllib.parse.quote(hostname, safe="")
    domain = client.get(domain_path) if project is not None else None
    if domain is not None:
        if not isinstance(domain, dict) or domain.get("name") != hostname:
            raise InventoryError("Foreign Pages custom domain")
        if domain.get("status") in BAD_STATUSES:
            raise InventoryError("Pages custom domain is unhealthy")
    if project is not None and hostname in (project.get("domains") or []) and domain is None:
        raise InventoryError("Inconsistent Pages domain inventory")

    dns_path = (
        "/zones/" + urllib.parse.quote(zone, safe="") + "/dns_records?"
        + urllib.parse.urlencode({"name": hostname, "per_page": 100})
    )
    records = client.get(dns_path)
    if not isinstance(records, list):
        raise InventoryError("Cannot inspect " + dns_label + " DNS")
    matching = [r for r in records if isinstance(r, dict) and r.get("name") == hostname]
    if len(matching) > 1:
        raise InventoryError("Duplicate DNS ownership")
    if matching:
        record = matching[0]
        if (
            alias is None
            or record.get("type") != "CNAME"
            or record.get("proxied") is not True
            or str(record.get("content", "")).rstrip(".") != alias
        ):
            raise InventoryError("Refusing foreign or unsafe " + dns_label + " DNS record")

    return {
        "project": "present" if project is not None else "absent",
        "domain": "present" if domain is not None else "absent",
        "dns": "present" if matching else "absent",
        # Inventory alone can never demonstrate authentication or authorization.
        "identity_gate": "not-verified",
        "deployment": "not-verified",
    }, project


def inspect(client, *, project_name, hostname) -> dict[str, str]:
    """Classify only the exact requested staging identity; fail on foreign assets."""
    inventory, _ = _inspect(client, project_name=project_name, hostname=hostname)
    return inventory


def require_empty_deployments(client, *, project_name, snapshot):
    """Prove both production and preview deployment inventories are empty."""
    if (not isinstance(snapshot, dict) or "latest_deployment" not in snapshot
            or "canonical_deployment" not in snapshot
            or snapshot["latest_deployment"] is not None
            or snapshot["canonical_deployment"] is not None):
        raise InventoryError("Pages deployment metadata does not prove emptiness")
    path = "/accounts/" + client.account + "/pages/projects/" + project_name
    deployments = client.get(path + "/deployments?per_page=1&page=1")
    if not isinstance(deployments, list) or deployments:
        raise InventoryError("Pages deployment inventory not proven empty")


def canonical_source_sha(deployment) -> str:
    """Strict direct-upload metadata only, not ownership or authentication proof."""
    if not isinstance(deployment, dict):
        raise InventoryError("Invalid canonical deployment metadata")
    trigger = deployment.get("deployment_trigger")
    metadata = trigger.get("metadata") if isinstance(trigger, dict) else None
    latest = deployment.get("latest_stage")
    sha = metadata.get("commit_hash") if isinstance(metadata, dict) else None
    if (deployment.get("environment") != "production"
            or deployment.get("is_skipped") is not False
            or not isinstance(latest, dict) or latest.get("status") != "success"
            or not isinstance(trigger, dict) or trigger.get("type") != "ad_hoc"
            or not isinstance(metadata, dict) or metadata.get("branch") != "main"
            or metadata.get("commit_dirty") is not False
            or not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{40}", sha)):
        raise InventoryError("Invalid canonical deployment metadata")
    return sha


def canonical_deployment_id(value) -> str:
    """Require the canonical UUID, never a mutable alias."""
    try:
        if isinstance(value, str) and str(uuid.UUID(value)) == value:
            return value
    except (ValueError, TypeError, AttributeError):
        pass
    raise InventoryError("Invalid canonical deployment ID")


def canonical_identity(deployment) -> tuple[str, str]:
    return canonical_source_sha(deployment), canonical_deployment_id(deployment.get("id"))


def validate_identity_pair(value) -> tuple[str, str]:
    """Validate a pinned or observed immutable identity, without provider calls."""
    if (not isinstance(value, tuple) or len(value) != 2
            or not isinstance(value[0], str) or not re.fullmatch(r"[a-f0-9]{40}", value[0])):
        raise InventoryError("Invalid canonical identity pair")
    return value[0], canonical_deployment_id(value[1])


def require_same_canonical_identity(expected, observed) -> tuple[str, str]:
    """Fail closed on malformed identity or a changed SHA/UUID; not provider CAS."""
    pinned = validate_identity_pair(expected)
    actual = validate_identity_pair(observed)
    if actual != pinned:
        raise InventoryError("Canonical deployment identity changed")
    return pinned


def observe_canonical_identity(client, *, project_name, hostname) -> tuple[str, str]:
    """Strict staging-only ownership and immutable identity for publisher fences."""
    inventory, project = _inspect(client, project_name=project_name, hostname=hostname)
    if any(inventory[key] != "present" for key in ("project", "domain", "dns")):
        raise InventoryError("Canonical staging ownership incomplete")
    return canonical_identity(project.get("canonical_deployment"))


def observe_canonical(client, *, project_name, hostname, protection_observer=None):
    """Observe provider metadata only; never attest access policy or deployed bytes."""
    inventory, project = _inspect(client, project_name=project_name, hostname=hostname)
    states = [inventory[k] for k in ("project", "domain", "dns")]
    result = {"provider": "cloudflare-pages", "environment": "staging",
              "project": project_name, "hostname": hostname,
              "identity_gate": "not-verified", "deployment": "not-verified"}
    if all(state == "absent" for state in states):
        return dict(result, status="absent")
    if any(state != "present" for state in states):
        return dict(result, status="blocked", reason="partial-ownership")
    deployment = project.get("canonical_deployment")
    if not isinstance(deployment, dict):
        return dict(result, status="blocked", reason="canonical-unavailable")
    try:
        sha = canonical_source_sha(deployment)
    except InventoryError:
        return dict(result, status="blocked", reason="canonical-invalid")
    result.update(status="canonical-observed", canonical_sha=sha)
    if protection_observer is not None:
        result["protection"] = protection_observer(project)
    return result


