#!/usr/bin/env python3
"""Explicit portal-only staging custody CAS; never activates or outputs proof."""
from pathlib import Path
import json
import os
import re
import subprocess
import sys

from chronicles_api_provision import resolve_vault
from identity_staging_registered_reader_policy import REGISTERED_SOURCES, ROOT_ONLY_SOURCES
from identity_staging_wrapper_fingerprint import diagnose_registered, trusted_registered_digests
from oci_control_plane import config_from_env, resolve_existing_host
from portal_identity_ready import release
from project_registered_custody import observe, reconcile
from project_staging_protection import read_public

ROOT = Path(__file__).resolve().parents[1]
REPO = "evilsysadmin/shadowops-infra"
PROJECT = "universe-portal"
SHA = re.compile(r"[a-f0-9]{40}\Z")
CONFIRM = "CREATE_PORTAL_STAGING_PROOF"


class PortalCustodyBlocked(ValueError):
    pass


def admitted(env):
    source = env.get("GITHUB_SHA", "")
    readers = env.get("PORTAL_READER_SHA", "")
    identity = env.get("PORTAL_IDENTITY_SHA", "")
    count = str(len(REGISTERED_SOURCES) + len(ROOT_ONLY_SOURCES))
    if (env.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or env.get("GITHUB_REPOSITORY") != REPO
            or env.get("GITHUB_REF") != "refs/heads/main"
            or env.get("PORTAL_CUSTODY_CONFIRM") != CONFIRM
            or not SHA.fullmatch(source) or readers != source
            or not SHA.fullmatch(identity)
            or env.get("PORTAL_READER_FILES") != count):
        raise PortalCustodyBlocked("Exact root reader proof and explicit portal approval required")
    return source, identity


def current_main():
    result = subprocess.run(
        ["gh", "api", "repos/" + REPO + "/commits/main", "--jq", ".sha"],
        capture_output=True, text=True, timeout=20, check=True)
    return result.stdout.strip()


def execute(sdk, env, **deps):
    source, identity = admitted(env)
    return reconcile_custody(sdk, env, PROJECT, source, identity, **deps)


def reconcile_custody(sdk, env, project, source, identity, *, root=ROOT, main_sha=current_main,
                      public_read=read_public, config=config_from_env, host=resolve_existing_host,
                      vault_find=resolve_vault, expected_digests=trusted_registered_digests,
                      probe=diagnose_registered, write=reconcile, inspect=observe):
    """One single-consumer CAS for an already admitted registered project."""
    def fence():
        if main_sha() != source:
            raise PortalCustodyBlocked("Reviewed Infra source superseded")
        release(public_read, identity)
    fence()
    settings = config(sdk, env)
    if settings.get("region") != "eu-frankfurt-1":
        raise PortalCustodyBlocked("Staging Vault region differs")
    compartment, _ = host(sdk, settings)
    vault, _, observed_compartment = vault_find(sdk, settings, compartment)
    if observed_compartment != compartment:
        raise PortalCustodyBlocked("Staging Vault scope changed")
    expected = expected_digests(root)
    def independently_compatible():
        fence()
        if probe(sdk, settings, expected) != "PORTAL_REGISTERED_READERS_CURRENT":
            raise PortalCustodyBlocked("Installed nonprivileged reader evidence unavailable")
        fence()
        return True
    result = write(sdk, settings, vault, compartment, project, root=root,
                   readers_compatible=independently_compatible)
    if (result.get("project") != project or result.get("status") != "present"
            or type(result.get("version")) is not int or result["version"] < 1
            or type(result.get("changed")) is not bool
            or result.get("activation") != "not-verified"):
        raise PortalCustodyBlocked("Unexpected custody receipt")
    current = inspect(sdk, settings, vault, compartment, project, root=root)
    if (current.get("project") != project or current.get("status") != "present"
            or current.get("version") != result["version"]):
        raise PortalCustodyBlocked("Post-CAS custody observation differs")
    return {"project": project, "status": "present", "version": result["version"],
            "changed": result["changed"], "activation": "not-verified", "reader_sha": source}


def main():
    try:
        # Refuse nonmanual or mismatched context before loading cloud tooling.
        admitted(os.environ)
        import oci
        print("PORTAL_REGISTERED_CUSTODY_VERIFIED " + json.dumps(execute(oci, os.environ), sort_keys=True))
        return 0
    except Exception as exc:
        # Fixed classification only; no provider output or secret material.
        reasons = {
            "Exact root reader proof and explicit portal approval required": "root-proof-or-approval",
            "Reviewed Infra source superseded": "infra-superseded",
            "Staging Vault region differs": "vault-region",
            "Staging Vault scope changed": "vault-scope",
            "Installed nonprivileged reader evidence unavailable": "reader-evidence",
            "Unexpected custody receipt": "unexpected-receipt",
            "Post-CAS custody observation differs": "inspect-current-custody",
        }
        reason = reasons.get(str(exc), "unclassified") if isinstance(exc, PortalCustodyBlocked) else "unclassified"
        print("PORTAL_REGISTERED_CUSTODY_BLOCKED type=" + type(exc).__name__ +
              " reason=" + reason, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
