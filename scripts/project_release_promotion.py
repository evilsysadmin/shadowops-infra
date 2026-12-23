"""Read-only, forward-only promotion planning for immutable green candidates.

Existing exact-head publishers remain unchanged. A plan is not a write permit:
the eventual publisher must re-read canonical, recheck lineage and verify ZIP.
"""
import json
import re
from datetime import datetime, timezone, timedelta
import project_release_admission as admission
import project_pages_inventory as pages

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


def plan_exact_promotion(reader, policy, canonical, candidate):
    """Admit the requested immutable forward candidate; never substitute HEAD."""
    require_sha(canonical)
    require_sha(candidate)
    if not policy.require_head_repository or not policy.require_artifact_run:
        raise admission.AdmissionError("Promotion requires strict provenance")
    head = admission.current_sha(reader, policy)
    if distance(reader, policy, candidate, head) is None:
        raise admission.AdmissionError("Queued candidate is outside current main lineage")
    if distance(reader, policy, canonical, head) is None:
        raise admission.AdmissionError("Canonical release is outside current main lineage")
    report = {"canonical_sha": canonical, "observed_head_sha": head,
              "publish_authorized": False, "archive": "not-verified"}
    if candidate == canonical:
        return {**report, "status": "no-forward-green-candidate"}
    if distance(reader, policy, canonical, candidate) is None:
        if distance(reader, policy, candidate, canonical) is not None:
            return {**report, "status": "no-forward-green-candidate"}
        raise admission.AdmissionError("Queued candidate diverges from canonical")
    proof = admission._admit_evidence(reader, candidate, policy)
    latest = admission.current_sha(reader, policy)
    require_forward(reader, policy, canonical, candidate, latest)
    return {**report, "status": "candidate-admitted", "source_sha": candidate,
            "latest_head_sha": latest, "proof": proof}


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


MAX_PIN_BYTES = 16 * 1024


def _unique_pin_pairs(pairs):
    row = {}
    for key, value in pairs:
        if key in row:
            raise admission.AdmissionError("Duplicate promotion pin field")
        row[key] = value
    return row


def validate_pin(pin, policy):
    """Validate the local immutable selection contract, never grant write authority."""
    if (not policy.require_head_repository or not policy.require_artifact_run
            or not isinstance(pin, dict) or set(pin) != {
                "schema_version", "repository", "workflow", "canonical_deployment_id", "plan"}
            or type(pin["schema_version"]) is not int or pin["schema_version"] != 1
            or pin["repository"] != policy.repository or pin["workflow"] != policy.workflow):
        raise admission.AdmissionError("Invalid promotion pin identity")
    try:
        pages.canonical_deployment_id(pin["canonical_deployment_id"])
    except pages.InventoryError:
        raise admission.AdmissionError("Invalid promotion pin deployment ID") from None
    plan = pin["plan"]
    if (not isinstance(plan, dict) or set(plan) != {
            "status", "canonical_sha", "observed_head_sha", "latest_head_sha",
            "publish_authorized", "archive", "source_sha", "proof"}
            or plan["status"] != "candidate-admitted"
            or plan["publish_authorized"] is not False or plan["archive"] != "not-verified"):
        raise admission.AdmissionError("Invalid promotion pin plan")
    for key in ("canonical_sha", "observed_head_sha", "latest_head_sha", "source_sha"):
        require_sha(plan[key])
    candidate = plan["source_sha"]
    if candidate == plan["canonical_sha"]:
        raise admission.AdmissionError("Promotion pin cannot target current canonical")
    proof = plan["proof"]
    if (not isinstance(proof, dict) or set(proof) != {
            "source_sha", "run_id", "artifact_id", "artifact_digest", "artifact_name"}
            or proof["source_sha"] != candidate
            or proof["artifact_name"] != policy.artifact_prefix + candidate
            or any(type(proof[key]) is not int or proof[key] <= 0 for key in ("run_id", "artifact_id"))
            or not isinstance(proof["artifact_digest"], str)
            or not admission.DIGEST.fullmatch(proof["artifact_digest"])):
        raise admission.AdmissionError("Invalid promotion pin artifact proof")
    return pin


def write_pin(path, policy, plan, deployment_id):
    """Write once in the trusted runner directory; never replace an existing pin."""
    pin = validate_pin({"schema_version": 1, "repository": policy.repository,
                        "workflow": policy.workflow, "canonical_deployment_id": deployment_id,
                        "plan": plan}, policy)
    data = (json.dumps(pin, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if len(data) > MAX_PIN_BYTES:
        raise admission.AdmissionError("Promotion pin exceeds size limit")
    try:
        with path.open("xb") as stream:
            stream.write(data)
    except OSError:
        raise admission.AdmissionError("Cannot create immutable promotion pin") from None
    return pin


def load_pin(path, policy, source_sha, digest):
    """Read bounded, duplicate-free evidence and match the exact package inputs."""
    require_sha(source_sha)
    if not isinstance(digest, str) or not admission.DIGEST.fullmatch(digest):
        raise admission.AdmissionError("Invalid promotion package digest")
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_PIN_BYTES:
            raise ValueError()
        with path.open("rb") as stream:
            raw = stream.read(MAX_PIN_BYTES + 1)
        if not 0 < len(raw) <= MAX_PIN_BYTES:
            raise ValueError()
        pin = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pin_pairs)
    except (OSError, ValueError, RecursionError):
        raise admission.AdmissionError("Invalid promotion pin file") from None
    pin = validate_pin(pin, policy)
    plan = pin["plan"]
    if plan["source_sha"] != source_sha or plan["proof"]["artifact_digest"] != digest:
        raise admission.AdmissionError("Pinned promotion does not match package inputs")
    return pin


def pinned_observer(observe, sha, deployment_id):
    """Adapt an immutable SHA/UUID observation to the existing SHA lineage fence."""
    require_sha(sha)
    pinned = pages.validate_identity_pair((sha, deployment_id))

    def verify():
        actual = observe()
        try:
            pages.require_same_canonical_identity(pinned, actual)
        except pages.InventoryError:
            raise admission.AdmissionError("Pinned canonical deployment changed") from None
        return sha

    return verify


def select_pinned_candidate(reader, policy, observe, path, *, now=None, candidate=None):
    """Select and revalidate one green forward candidate, then persist its pin.

    The caller supplies its trusted ownership/private-policy observer. Returns
    None for a no-op; otherwise returns the local pin, not a publication permit.
    """
    canonical, deployment_id = pages.validate_identity_pair(observe())
    verify = pinned_observer(observe, canonical, deployment_id)
    plan = (plan_promotion(reader, policy, canonical) if candidate is None
            else plan_exact_promotion(reader, policy, canonical, candidate))
    if plan["status"] == "no-forward-green-candidate":
        verify()
        return None
    if plan["status"] != "candidate-admitted":
        raise admission.AdmissionError("Unexpected promotion plan")
    revalidate_promotion(reader, policy, plan, verify, now=now)
    return write_pin(path, policy, plan, deployment_id)


def revalidate_pinned_candidate(reader, policy, observe, path, source_sha, digest, *, now=None):
    """Revalidate the selected candidate, without selecting another or writing."""
    pin = load_pin(path, policy, source_sha, digest)
    plan = pin["plan"]
    verify = pinned_observer(observe, plan["canonical_sha"], pin["canonical_deployment_id"])
    return revalidate_promotion(reader, policy, plan, verify, now=now)
