"""Read-only same-source Worker refresh eligibility. No publication authority.

A v1 composite tag is opaque: a mismatch alone cannot distinguish a rebuilt
game artifact from a changed Worker. Require a reviewed prior Worker digest
that reconstructs the existing canonical tag with the exact admitted ZIP.
"""
from datetime import datetime, timezone, timedelta
import re

import project_release_admission as admission
import project_release_promotion as promotion
import tactical_composite_release as composite

DEPLOYMENT_ID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\Z")

def snapshot(project, sha):
    state, tag = composite.canonical_tag(project, sha)
    deployment = project.get("canonical_deployment")
    identifier = deployment.get("id") if isinstance(deployment, dict) else None
    if state != "marked" or not isinstance(identifier, str) or not DEPLOYMENT_ID.fullmatch(identifier):
        raise admission.AdmissionError("Marked canonical deployment identity required")
    return {"deployment_id": identifier, "tag": tag}

def recent_run(reader, policy, proof, now):
    run_id = proof.get("run_id")
    if type(run_id) is not int or run_id <= 0:
        raise admission.AdmissionError("Invalid refresh run ID")
    run = reader.get(f"/repos/{policy.repository}/actions/runs/{run_id}")
    repo = run.get("head_repository") if isinstance(run, dict) else None
    if (not isinstance(run, dict) or run.get("id") != run_id
            or run.get("head_sha") != proof.get("source_sha")
            or run.get("head_branch") != "main" or run.get("event") != "push"
            or run.get("status") != "completed" or run.get("conclusion") != "success"
            or run.get("path") != ".github/workflows/" + policy.workflow
            or not isinstance(repo, dict) or repo.get("full_name") != policy.repository):
        raise admission.AdmissionError("Refresh run provenance changed")
    created = run.get("created_at")
    try:
        if not isinstance(created, str) or not re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", created):
            raise ValueError()
        clock = datetime.now(timezone.utc) if now is None else now
        if not isinstance(clock, datetime) or clock.tzinfo is None:
            raise ValueError()
        age = clock - datetime.fromisoformat(created.replace("Z", "+00:00"))
    except (ValueError, TypeError, OverflowError):
        raise admission.AdmissionError("Refresh run age unavailable") from None
    if not timedelta(0) <= age <= promotion.MAX_CANDIDATE_AGE:
        raise admission.AdmissionError("Refresh run outside promotion age window")

def plan_refresh(reader, policy, observe_project, sha, previous_worker, reviewed_worker, *, now=None):
    """Plan only; caller must supply reviewed prior and current Worker digests.

    The provider project must be obtained through the trusted private-project
    reader. A matching metadata tag is not independent byte attestation.
    """
    if not policy.require_head_repository or not policy.require_artifact_run:
        raise admission.AdmissionError("Refresh requires strict source provenance")
    if not isinstance(sha, str) or not admission.SHA.fullmatch(sha):
        raise admission.AdmissionError("Invalid refresh source SHA")
    for value in (previous_worker, reviewed_worker):
        if not isinstance(value, str) or not composite.SHA256.fullmatch(value):
            raise admission.AdmissionError("Invalid reviewed Worker digest")
    if previous_worker == reviewed_worker:
        raise admission.AdmissionError("No reviewed Worker change")
    canonical = snapshot(observe_project(), sha)
    proof = admission.admit(reader, sha, policy)
    if proof.get("source_sha") != sha:
        raise admission.AdmissionError("Refresh proof source mismatch")
    recent_run(reader, policy, proof, now)
    prior_tag = composite.composite(sha, proof["artifact_digest"], previous_worker)
    target_tag = composite.composite(sha, proof["artifact_digest"], reviewed_worker)
    if canonical["tag"] != prior_tag:
        raise admission.AdmissionError("Cannot establish same-artifact predecessor")
    if admission.current_sha(reader, policy) != sha:
        raise admission.AdmissionError("Source main advanced during refresh selection")
    if snapshot(observe_project(), sha) != canonical:
        raise admission.AdmissionError("Canonical deployment changed during refresh selection")
    return {"status": "worker-refresh-eligible", "source_sha": sha,
            "canonical": canonical, "proof": proof, "previous_worker": previous_worker,
            "reviewed_worker": reviewed_worker, "target_tag": target_tag,
            "archive": "not-verified", "publish_authorized": False}

def revalidate_refresh(reader, policy, observe_project, plan, reviewed_worker, *, now=None):
    if (not isinstance(plan, dict) or plan.get("status") != "worker-refresh-eligible"
            or plan.get("publish_authorized") is not False
            or plan.get("reviewed_worker") != reviewed_worker):
        raise admission.AdmissionError("Invalid pinned refresh plan")
    current = plan_refresh(reader, policy, observe_project, plan.get("source_sha"),
                           plan.get("previous_worker"), reviewed_worker, now=now)
    if current != plan:
        raise admission.AdmissionError("Pinned refresh evidence changed")
    return current
