"""Read-only inventory and receipt classification for locked-domain recovery.

No provider writer and no dispatch. Candidate phases are not permission to
replay an uncertain write. A prior receipt alone never proves live ownership.
"""
from dataclasses import dataclass
import json
import os
import re
import sys

import project_onboarding as onboarding
import project_pages_inventory as pages
import project_registered_holding as holding
import project_registered_holding_evidence as evidence
import project_registered_pages_provision as registered


@dataclass(frozen=True)
class HoldingReceipt:
    sha: str
    request_id: str
    combined_run_id: int | None = None

    def verify(self, reader, project):
        if self.combined_run_id is None:
            return evidence.verify(reader, project, self.sha, self.request_id)
        return evidence.verify_historical_combined_holding(
            reader, project, self.sha, self.request_id, self.combined_run_id)


PARTIAL = ("present", "present", "absent")


def observe(project, *, client, reader=None, receipt=None, uncertain_write=False,
            root=onboarding.ROOT, check=holding.probe):
    item = onboarding.catalog(root).get(project)
    if not item or item.get("staging_domain") != onboarding.LOCKED_DOMAIN:
        raise onboarding.OnboardingError("Recovery observation requires locked-domain-only profile")
    if type(uncertain_write) is not bool or (receipt is not None and
            (not isinstance(receipt, HoldingReceipt) or reader is None)):
        raise onboarding.OnboardingError("Invalid recovery observation context")
    name, host = registered._locked_target(project, root)
    base = {"project": project, "environment": "staging", "hostname": host,
            "scope": "locked-domain-only", "write_authorized": False,
            "publication_authorized": False, "game_ready": False}

    def blocked(reason):
        return {**base, "status": "review-required", "reason": reason, "candidate_phase": None}

    def candidate(status, phase):
        # Even proven apparent absence after an ambiguous write is not replay authority.
        if uncertain_write:
            return blocked("uncertain-write-requires-review")
        return {**base, "status": status, "candidate_phase": phase}

    try:
        inventory, snapshot = pages._inspect(client, project_name=name, hostname=host)
        state = registered._states(inventory)
        if state == registered.ABSENT:
            if receipt is not None:
                return blocked("prior-holding-not-present")
            return candidate("absent-observed", "pages")
        if state not in (registered.EMPTY, PARTIAL, registered.OWNED):
            return blocked("unexpected-provider-state")
        if (state == registered.EMPTY and isinstance(snapshot, dict)
                and "canonical_deployment" in snapshot and "latest_deployment" in snapshot
                and snapshot["canonical_deployment"] is None and snapshot["latest_deployment"] is None):
            if receipt is not None:
                return blocked("prior-holding-not-present")
            holding.inventory(project, client, root=root, empty=True)
            return candidate("empty-policy-observed", "holding")
        if receipt is None:
            return blocked("exact-holding-receipt-required")
        run_id = receipt.verify(reader, project)
        pinned = pages.canonical_identity(snapshot.get("canonical_deployment"))
        if pinned[0] != receipt.sha:
            return blocked("holding-revision-mismatch")
        holding.postflight(project, receipt.sha, client, root=root, check=check,
                           allow_routing=True, require_owned=state == registered.OWNED)
        fresh, observed = pages._inspect(client, project_name=name, hostname=host)
        if registered._states(fresh) != state:
            return blocked("provider-state-changed")
        pages.require_same_canonical_identity(pinned, pages.canonical_identity(observed.get("canonical_deployment")))
        if state == registered.OWNED:
            return {**base, "status": "locked-domain-observed", "candidate_phase": None,
                    "holding_run_id": run_id, "holding_source_sha": pinned[0],
                    "canonical_deployment_id": pinned[1], "recovery": "no-write-needed"}
        if state == PARTIAL:
            return blocked("partial-domain-observed-review-required")
        result = candidate("holding-observed", "domain")
        if result["status"] == "holding-observed":
            result.update(holding_run_id=run_id, holding_source_sha=pinned[0],
                          canonical_deployment_id=pinned[1])
        return result
    except (pages.InventoryError, registered.ProvisionError, holding.HoldingBlocked,
            evidence.EvidenceBlocked, OSError, TypeError, KeyError, AttributeError):
        return blocked("provider-or-receipt-unverified")

def validate_locked_request(project, *, env, root=onboarding.ROOT):
    """Fail closed on disabled, foreign, reused or wrongly parameterized dispatch."""
    expected = {"GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REPOSITORY": "evilsysadmin/shadowops-infra",
                "GITHUB_REF": "refs/heads/main", "GITHUB_ACTOR": "evilsysadmin",
                "GITHUB_RUN_ATTEMPT": "1", "REGISTERED_LOCKED_MODE": "enabled",
                "REGISTERED_PAGES_CONFIRM": registered.CONFIRM}
    item = onboarding.catalog(root).get(project)
    if (not item or item.get("staging_domain") != onboarding.LOCKED_DOMAIN
            or any(env.get(k) != v for k, v in expected.items())):
        raise onboarding.OnboardingError("Combined locked onboarding context required")
    if (env.get("REGISTERED_PAGES_APPLY_ENABLED") != "enabled"
            or not re.fullmatch(r"[a-f0-9]{40}", env.get("GITHUB_SHA", ""))
            or not re.fullmatch(r"[1-9][0-9]{0,19}", env.get("GITHUB_RUN_ID", ""))
            or env.get("REVIEWED_INFRA_SHA", "") not in ("", env.get("GITHUB_SHA"))
            or any(env.get(k, "") for k in ("MANUAL_REQUEST_ID", "MANUAL_HOLDING_SHA", "MANUAL_HOLDING_REQUEST_ID"))):
        raise onboarding.OnboardingError("Combined locked onboarding request not admitted")


def main(argv, *, env=None):
    """Validate a request or read first-dispatch inventory. Never retries or writes."""
    env = os.environ if env is None else env
    try:
        if len(argv) != 2 or argv[0] not in ("check-request", "preflight-fresh"):
            raise onboarding.OnboardingError("Invalid locked recovery operation")
        validate_locked_request(argv[1], env=env)
        if argv[0] == "check-request":
            print("LOCKED_ONBOARDING_REQUEST_VERIFIED")
            return 0
        report = observe(argv[1], client=pages.CloudflareClient(env))
        if report["status"] != "absent-observed":
            print("LOCKED_ONBOARDING_FRESH_BLOCKED; inspect prior request, no writes")
            return 1
        print("LOCKED_ONBOARDING_FRESH_OBSERVED " + json.dumps(report, sort_keys=True))
        return 0
    except (ValueError, OSError):
        print("LOCKED_ONBOARDING_REQUEST_BLOCKED; no writes")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
