"""Trusted Tactical staging promotion adapter; no provider mutations here."""
import json
import os
import sys
from pathlib import Path
import project_onboarding as onboarding
import project_pages_inventory as pages
import project_release_admission as admission
import project_release_promotion as promotion
import tactical_staging_publish as publisher

def policy_and_reader(token):
    policy, required = onboarding.release_registration("tactical-shadowops")
    if (policy.repository != "evilsysadmin/tactical-shadowops"
            or policy.artifact_prefix != "tactical-staging-" or not required
            or not policy.require_head_repository or not policy.require_artifact_run):
        raise admission.AdmissionError("Unexpected Tactical promotion policy")
    return policy, promotion.PromotionReader(policy, token)

def canonical_identity(client):
    observed = pages.observe_canonical_identity(
        client, project_name="tactical-staging",
        hostname="staging.tactical.shadowops.dpdns.org")
    private = publisher.require_private(client)
    try:
        publisher.require_existing_binding(private)
    except publisher.ReadinessBlocked:
        raise admission.AdmissionError("Existing Tactical binding metadata invalid") from None
    actual = pages.canonical_identity(private.get("canonical_deployment"))
    try:
        pages.require_same_canonical_identity(observed, actual)
    except pages.InventoryError:
        raise admission.AdmissionError("Canonical Tactical staging changed during observation") from None
    return observed


def select(reader, policy, observe, pin, candidate=None):
    pinned = promotion.select_pinned_candidate(reader, policy, observe, pin, candidate=candidate)
    if pinned is None:
        return {"admitted": "false"}
    proof = pinned["plan"]["proof"]
    return {"admitted": "true", "promotion": "true", **{
        key: proof[key] for key in ("source_sha", "run_id", "artifact_id", "artifact_digest")}}


def fence(reader, policy, observe, pin, source_sha, digest):
    return promotion.revalidate_pinned_candidate(
        reader, policy, observe, pin, source_sha, digest)


# Fixed public reason codes only. Do not print exception text, URLs, provider
# payloads, headers or arbitrary values from protected runners.
_ADMISSION_REASONS = {
    "Unexpected Tactical promotion policy": "policy",
    "Existing Tactical binding metadata invalid": "binding-metadata",
    "Canonical Tactical staging changed during observation": "canonical-changed",
    "Canonical release is outside current main lineage": "canonical-lineage",
    "Queued candidate is outside current main lineage": "candidate-lineage",
    "Queued candidate diverges from canonical": "candidate-lineage",
    "Candidate is not forward from canonical": "candidate-lineage",
    "Candidate no longer belongs to source main": "candidate-lineage",
    "Promotion ancestry evidence missing": "ancestry-evidence",
    "Promotion ancestry evidence invalid": "ancestry-evidence",
    "Inconsistent promotion ancestry evidence": "ancestry-evidence",
    "Invalid bounded promotion run inventory": "run-inventory",
    "Invalid promotion run": "run-inventory",
    "Ambiguous closest green candidate": "ambiguous-candidate",
    "GitHub evidence path outside allowlist": "github-route",
    "GH_TOKEN required for private source evidence": "github-auth",
    "Source API non-200": "github-http",
    "Source API response too large": "github-response-budget",
    "Source API response invalid": "github-response",
    "Cannot establish current source main": "source-main",
    "Source CI run inventory unavailable": "source-ci-inventory",
    "No green exact-main source CI push run": "source-ci-not-green",
    "Source CI job evidence missing": "source-ci-jobs",
    "Unique source job required: validate": "source-ci-jobs",
    "Unexpected source CI job layout": "source-ci-jobs",
    "Source CI job not green": "source-ci-jobs",
    "Source CI step evidence unavailable": "source-ci-steps",
    "Required source CI step skipped": "source-ci-steps",
    "Source artifacts unavailable": "source-artifacts",
    "Unique source dist artifact required": "source-artifact-unique",
    "Source artifact missing SHA256, expired or oversized": "source-artifact-metadata",
    "Source artifact run provenance mismatch": "source-artifact-provenance",
    "Pinned artifact proof changed": "pinned-artifact-changed",
    "Pinned run evidence missing": "pinned-run-evidence",
    "Pinned run provenance changed": "pinned-run-provenance",
    "Pinned run age unavailable": "pinned-run-age",
    "Pinned candidate outside promotion age window": "pinned-run-age",
    "Canonical release changed since selection": "canonical-changed",
    "Canonical release changed during revalidation": "canonical-changed",
    "Pinned canonical deployment changed": "canonical-changed",
    "Invalid pinned promotion plan": "local-pin",
    "Cannot create immutable promotion pin": "local-pin",
    "Invalid promotion pin file": "local-pin",
    "Pinned promotion does not match package inputs": "local-pin",
}


def blocked_reason(exc):
    if isinstance(exc, admission.SourceGithubUnavailable):
        return "github-unavailable"
    if isinstance(exc, admission.SourceCIPending):
        return "source-ci-pending"
    if isinstance(exc, admission.AdmissionError):
        return _ADMISSION_REASONS.get(str(exc), "unclassified-admission")
    if isinstance(exc, pages.InventoryError):
        return "canonical-inventory"
    if isinstance(exc, publisher.ReadinessBlocked):
        return "staging-readiness"
    return "unclassified"


def main():
    try:
        policy, reader = policy_and_reader(os.environ.get("GH_TOKEN", ""))
        client = publisher.Client(os.environ)
        observe = lambda: canonical_identity(client)
        pin = Path(os.environ["RUNNER_TEMP"]) / "tactical-promotion-pin.json"
        if sys.argv[1:] == ["select"]:
            outputs = select(reader, policy, observe, pin, os.environ.get("QUEUED_SOURCE_SHA") or None)
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
                for key, value in outputs.items():
                    out.write(f"{key}={value}\n")
            print("TACTICAL_PROMOTION_SELECTION " + json.dumps(outputs, sort_keys=True))
        elif sys.argv[1:] == ["fence"]:
            receipt = fence(reader, policy, observe, pin,
                            os.environ["SOURCE_SHA"], os.environ["DIGEST"])
            print("TACTICAL_PROMOTION_REVALIDATED " + json.dumps(receipt, sort_keys=True))
        else:
            raise admission.AdmissionError("Unexpected promotion command")
        return 0
    except Exception as exc:
        # Never emit provider payloads or credentials from protected runner.
        print("TACTICAL_PROMOTION_BLOCKED type=" + type(exc).__name__
              + " reason=" + blocked_reason(exc), file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
