#!/usr/bin/env python3
"""Explicit registered-project staging custody CAS; never activates or outputs proof.

Same contract as the portal operator (portal_registered_custody.py): an exact
root reader receipt for the current reviewed Infra main, the exact live
Identity source, a fresh installed-reader fingerprint before the single
compare-and-swap, and a post-CAS observation. Only a project admitted by the
reviewed registered Identity policy can be selected. The portal keeps its own
operator and workflow.
"""
import json
import os
import re
import sys

from identity_staging_registered_reader_policy import REGISTERED_SOURCES, ROOT_ONLY_SOURCES
from portal_registered_custody import (PROJECT as PORTAL, REPO, ROOT, PortalCustodyBlocked,
                                       reconcile_custody)
from project_registered_identity import ConsumerPolicy, RegisteredIdentityBlocked
from oci_control_plane import InventoryError
from radar_identity_vault import CustodyBlocked

SHA = re.compile(r"[a-f0-9]{40}\Z")
SLUG = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")
CONFIRM = "CREATE_REGISTERED_STAGING_PROOF"
ADMISSION = "Exact root reader proof and explicit registered approval required"
PROJECT_BLOCKED = "Registered project not eligible"


class RegisteredCustodyBlocked(PortalCustodyBlocked):
    pass


def admitted(env, *, root=ROOT):
    project = env.get("REGISTERED_PROJECT", "")
    source = env.get("GITHUB_SHA", "")
    readers = env.get("REGISTERED_READER_SHA", "")
    identity = env.get("REGISTERED_IDENTITY_SHA", "")
    count = str(len(REGISTERED_SOURCES) + len(ROOT_ONLY_SOURCES))
    if (env.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or env.get("GITHUB_REPOSITORY") != REPO
            or env.get("GITHUB_REF") != "refs/heads/main"
            or env.get("REGISTERED_CUSTODY_CONFIRM") != CONFIRM
            or not SHA.fullmatch(source) or readers != source
            or not SHA.fullmatch(identity)
            or env.get("REGISTERED_READER_FILES") != count):
        raise RegisteredCustodyBlocked(ADMISSION)
    if not isinstance(project, str) or not SLUG.fullmatch(project) or len(project) > 45 or project == PORTAL:
        raise RegisteredCustodyBlocked(PROJECT_BLOCKED)
    try:
        policy = ConsumerPolicy(project, root=root)
    except RegisteredIdentityBlocked:
        raise RegisteredCustodyBlocked(PROJECT_BLOCKED) from None
    # The project name, never its audience: receipts name the project.
    if policy.project != project:
        raise RegisteredCustodyBlocked(PROJECT_BLOCKED)
    return project, source, identity


def execute(sdk, env, **deps):
    project, source, identity = admitted(env, root=deps.get("root", ROOT))
    return reconcile_custody(sdk, env, project, source, identity, **deps)


REASONS = {
    ADMISSION: "root-proof-or-approval",
    PROJECT_BLOCKED: "project-not-registered",
    "Reviewed Infra source superseded": "infra-superseded",
    "Staging Vault region differs": "vault-region",
    "Staging Vault scope changed": "vault-scope",
    "Installed nonprivileged reader evidence unavailable": "reader-evidence",
    "Unexpected custody receipt": "unexpected-receipt",
    "Post-CAS custody observation differs": "inspect-current-custody",
}


AGENT_REASONS = {
    "OCI Run Command plugin not healthy": "agent-unhealthy",
    "Host fingerprint execution timed out": "agent-poll-timeout",
    "Host fingerprint command receipt missing": "agent-command-receipt-missing",
    "Host fingerprint FAILED": "agent-command-failed",
    "Host fingerprint TIMED_OUT": "agent-command-timed-out",
    "Host fingerprint CANCELED": "agent-command-canceled",
    "Host fingerprint BAD_EXIT": "agent-command-exit",
    "Unexpected registered host diagnostic output": "agent-receipt-invalid",
    "Malformed registered reader diagnostic": "agent-receipt-invalid",
    "Registered reader comparison source missing or unsafe": "reader-source-invalid",
    "Registered reader catalog inventory differs": "reader-catalog-invalid",
}
VAULT_REASONS = {
    "Update not verified; inspect before retry": "vault-update-unverified-inspect",
    "Unexpected custody state; inspect before retry": "vault-state-unexpected-inspect",
    "Custody readback mismatch": "vault-readback-mismatch-inspect",
    "Unique existing active staging custody required": "vault-custody-ambiguous",
    "Existing active staging custody required": "vault-custody-invalid",
    "Current secret identity changed": "vault-secret-identity-changed",
    "Current secret version has not converged": "vault-read-lag",
    "Current secret version changed": "vault-version-changed",
    "Concurrent custody change": "vault-concurrent-change",
    "Exact observed custody version required": "vault-version-invalid",
    "Invalid bundle size": "vault-bundle-size-invalid",
}


def blocked_reason(exc):
    if isinstance(exc, InventoryError):
        return AGENT_REASONS.get(str(exc), "inventory-unclassified")
    if isinstance(exc, CustodyBlocked):
        return VAULT_REASONS.get(str(exc), "vault-unclassified")
    if isinstance(exc, PortalCustodyBlocked):
        return REASONS.get(str(exc), "unclassified")
    return "unclassified"


def main():
    try:
        # Refuse nonmanual, mismatched or unregistered context before cloud tooling.
        admitted(os.environ)
        import oci
        print("REGISTERED_CUSTODY_VERIFIED " + json.dumps(execute(oci, os.environ), sort_keys=True))
        return 0
    except Exception as exc:
        # Fixed classification only; no provider output or secret material.
        reason = blocked_reason(exc)
        print("REGISTERED_CUSTODY_BLOCKED type=" + type(exc).__name__ + " reason=" + reason,
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
