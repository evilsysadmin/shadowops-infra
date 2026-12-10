"""Read-only, forward-only promotion planning for immutable green candidates.

Existing exact-head publishers remain unchanged. A plan is not a write permit:
the eventual publisher must re-read canonical, recheck lineage and verify ZIP.
"""
import re
from datetime import datetime, timezone, timedelta
import project_release_admission as admission

MAX_RUNS = 20
MAX_CANDIDATE_AGE = timedelta(hours=48)

class PromotionReader(admission.GithubEvidenceReader):
    """Same bounded GET-only reader, two additional repository-local routes."""
    def _allowed_route(self):
        prefix = re.escape("/repos/" + self.policy.repository)
        return ("(?:" + super()._allowed_route() + "|" + prefix
                + r"/compare/[a-f0-9]{40}\.\.\.[a-f0-9]{40}|"
                + prefix + r"/actions/runs/[1-9][0-9]*|"
                + prefix + "/actions/workflows/" + re.escape(self.policy.workflow)
                + r"/runs\?branch=main&event=push&status=success&per_page=20)")

def require_sha(value):
    if not isinstance(value, str) or not admission.SHA.fullmatch(value):
        raise admission.AdmissionError("Invalid promotion SHA")
    return value

def distance(reader, policy, older, newer):
    """Number of commits ahead if older is ancestor; None for other lineage."""
    require_sha(older)
    require_sha(newer)
    if older == newer:
        return 0
    data = reader.get(f"/repos/{policy.repository}/compare/{older}...{newer}")
    if not isinstance(data, dict):
        raise admission.AdmissionError("Promotion ancestry evidence missing")
    status = data.get("status")
    base = data.get("base_commit")
    merge_base = data.get("merge_base_commit")
    ahead, behind = data.get("ahead_by"), data.get("behind_by")
    if (not isinstance(base, dict) or base.get("sha") != older
            or not isinstance(merge_base, dict)
            or not isinstance(merge_base.get("sha"), str)
            or not admission.SHA.fullmatch(merge_base["sha"])
            or type(ahead) is not int or type(behind) is not int
            or ahead < 0 or behind < 0):
        raise admission.AdmissionError("Promotion ancestry evidence invalid")
    if status == "ahead" and ahead > 0 and behind == 0 and merge_base["sha"] == older:
        return ahead
    if status == "behind" and ahead == 0 and behind > 0 and merge_base["sha"] == newer:
        return None
    if status == "diverged" and ahead > 0 and behind > 0 and merge_base["sha"] not in (older, newer):
        return None
    raise admission.AdmissionError("Inconsistent promotion ancestry evidence")

def require_forward(reader, policy, canonical, candidate, head):
    if canonical == candidate or distance(reader, policy, canonical, candidate) is None:
        raise admission.AdmissionError("Candidate is not forward from canonical")
    if distance(reader, policy, candidate, head) is None:
        raise admission.AdmissionError("Candidate no longer belongs to source main")

def plan_promotion(reader, policy, canonical):
    """Pick a recent strict green ancestor, without demanding HEAD equality."""
    require_sha(canonical)
    if not policy.require_head_repository or not policy.require_artifact_run:
        raise admission.AdmissionError("Promotion requires strict provenance")
    head = admission.current_sha(reader, policy)
    if distance(reader, policy, canonical, head) is None:
        raise admission.AdmissionError("Canonical release is outside current main lineage")
    result = reader.get(f"/repos/{policy.repository}/actions/workflows/{policy.workflow}"
                        "/runs?branch=main&event=push&status=success&per_page=20")
    runs = result.get("workflow_runs") if isinstance(result, dict) else None
    if not isinstance(runs, list) or len(runs) > MAX_RUNS:
        raise admission.AdmissionError("Invalid bounded promotion run inventory")
    candidates = {}
    for run in runs:
        if not isinstance(run, dict):
            raise admission.AdmissionError("Invalid promotion run")
        repo = run.get("head_repository")
        if (run.get("head_branch") != "main" or run.get("event") != "push"
                or run.get("status") != "completed" or run.get("conclusion") != "success"
                or not isinstance(repo, dict) or repo.get("full_name") != policy.repository):
            continue
        sha = require_sha(run.get("head_sha"))
        if sha == canonical or sha in candidates:
            continue
        lag = distance(reader, policy, sha, head)
        if lag is None or distance(reader, policy, canonical, sha) is None:
            continue
        candidates[sha] = lag
    report = {"canonical_sha": canonical, "observed_head_sha": head,
              "publish_authorized": False, "archive": "not-verified"}
    if not candidates:
        return {**report, "status": "no-forward-green-candidate"}
    nearest = min(candidates.values())
    best = [sha for sha, lag in candidates.items() if lag == nearest]
    if len(best) != 1:
        raise admission.AdmissionError("Ambiguous closest green candidate")
    candidate = best[0]
    # The existing strict job/artifact validation is reused without pretending
    # that the selected commit is HEAD. The new fence is explicit below.
    proof = admission._admit_evidence(reader, candidate, policy)
    latest = admission.current_sha(reader, policy)
    require_forward(reader, policy, canonical, candidate, latest)
    return {**report, "status": "candidate-admitted",
            "source_sha": candidate, "latest_head_sha": latest,
            "proof": proof}


def revalidate_promotion(reader, policy, plan, observe_canonical, *, now=None):
    """Recheck a pinned candidate, never select another one or authorize writes.

    A future serialized publisher must still verify the archive, maintain
    trusted Infra revision and execute this fence immediately before writes.
    """
    if not policy.require_head_repository or not policy.require_artifact_run:
        raise admission.AdmissionError("Promotion requires strict provenance")
    if (not isinstance(plan, dict) or plan.get("status") != "candidate-admitted"
            or plan.get("publish_authorized") is not False):
        raise admission.AdmissionError("Invalid pinned promotion plan")
    canonical = require_sha(plan.get("canonical_sha"))
    candidate = require_sha(plan.get("source_sha"))
    proof = plan.get("proof")
    if not isinstance(proof, dict) or proof.get("source_sha") != candidate:
        raise admission.AdmissionError("Invalid pinned artifact proof")
    run_id = proof.get("run_id")
    if type(run_id) is not int or run_id <= 0:
        raise admission.AdmissionError("Invalid pinned run ID")
    if observe_canonical() != canonical:
        raise admission.AdmissionError("Canonical release changed since selection")
    current = admission._admit_evidence(reader, candidate, policy)
    if current != proof:
        raise admission.AdmissionError("Pinned artifact proof changed")
    run = reader.get(f"/repos/{policy.repository}/actions/runs/{run_id}")
    if not isinstance(run, dict):
        raise admission.AdmissionError("Pinned run evidence missing")
    repo = run.get("head_repository")
    if (run.get("id") != run_id or run.get("head_sha") != candidate
            or run.get("head_branch") != "main" or run.get("event") != "push"
            or run.get("status") != "completed" or run.get("conclusion") != "success"
            or not isinstance(repo, dict) or repo.get("full_name") != policy.repository
            or run.get("path") != ".github/workflows/" + policy.workflow):
        raise admission.AdmissionError("Pinned run provenance changed")
    created = run.get("created_at")
    try:
        if not isinstance(created, str) or not re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", created):
            raise ValueError()
        started = datetime.fromisoformat(created.replace("Z", "+00:00"))
        clock = datetime.now(timezone.utc) if now is None else now
        if not isinstance(clock, datetime) or clock.tzinfo is None:
            raise ValueError()
        age = clock - started
    except (ValueError, TypeError, OverflowError):
        raise admission.AdmissionError("Pinned run age unavailable") from None
    if not timedelta(0) <= age <= MAX_CANDIDATE_AGE:
        raise admission.AdmissionError("Pinned candidate outside promotion age window")
    head = admission.current_sha(reader, policy)
    require_forward(reader, policy, canonical, candidate, head)
    if observe_canonical() != canonical:
        raise admission.AdmissionError("Canonical release changed during revalidation")
    return {"status": "candidate-revalidated", "source_sha": candidate,
            "canonical_sha": canonical, "observed_head_sha": head,
            "proof": current, "archive": "not-verified", "publish_authorized": False}
