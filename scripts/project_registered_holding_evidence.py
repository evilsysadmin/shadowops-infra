"""Bounded read-only proof of an exact registered holding workflow run."""
import json
import re
import urllib.error
import urllib.request

from project_staging_protection import NoRedirect

REPO = "evilsysadmin/shadowops-infra"
WORKFLOW = "project-onboarding.yml"
LOCKED_PLAN_STEPS = ("Validate explicit consolidated locked request",)
PAGES_STEPS = ("Require current reviewed Infra main",
               "Observe a fresh locked target without mutation",
               "Reconcile only an absent or empty registered Pages project")
STEPS = ("Validate exact request and select per-project deploy credential",
         "Build exact deny-all holding shell",
         "Admit exact empty project and independent deploy credential",
         "Deploy only the deny-all holding Worker",
         "Verify canonical holding release and deny all aliases")


class EvidenceBlocked(ValueError):
    pass


class Reader:
    def __init__(self, token):
        if not token:
            raise EvidenceBlocked("Actions read credential required")
        self.token = token

    def get(self, path):
        prefix = "/repos/" + REPO + "/actions/"
        if not re.fullmatch(re.escape(prefix) +
                r"(?:workflows/project-onboarding\.yml/runs\?head_sha=[a-f0-9]{40}&branch=main&event=workflow_dispatch&per_page=100|runs/[1-9][0-9]*|runs/[1-9][0-9]*/attempts/1/jobs\?per_page=100)", path):
            raise EvidenceBlocked("Unexpected Actions evidence path")
        request = urllib.request.Request("https://api.github.com" + path, headers={
            "Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"})
        try:
            with urllib.request.build_opener(NoRedirect()).open(request, timeout=20) as response:
                raw = response.read(2_000_001)
                if response.status != 200 or len(raw) > 2_000_000:
                    raise EvidenceBlocked("Actions evidence unavailable")
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise EvidenceBlocked("Invalid Actions evidence")
            return data
        except (urllib.error.URLError, OSError, UnicodeError, ValueError):
            raise EvidenceBlocked("Actions evidence unavailable") from None


def _validate_request(project, sha, request_id):
    if (not isinstance(project, str) or len(project) > 45
            or not re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", project)
            or not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{40}", sha)
            or not isinstance(request_id, str) or not re.fullmatch(r"[a-f0-9]{32}", request_id)):
        raise EvidenceBlocked("Exact holding execution required")


def _run_identity(row, sha, title):
    if (not isinstance(row, dict) or row.get("display_title") != title
            or row.get("head_sha") != sha or row.get("head_branch") != "main"
            or row.get("event") != "workflow_dispatch" or row.get("run_attempt") != 1
            or not isinstance(row.get("actor"), dict) or row["actor"].get("login") != "evilsysadmin"
            or not isinstance(row.get("head_repository"), dict) or row["head_repository"].get("full_name") != REPO
            or row.get("path") not in (".github/workflows/" + WORKFLOW,
                                       ".github/workflows/" + WORKFLOW + "@refs/heads/main")
            or type(row.get("id")) is not int or row["id"] <= 0):
        raise EvidenceBlocked("Unverified holding execution")


def _completed_jobs(reader, run_id, required):
    data = reader.get("/repos/" + REPO + "/actions/runs/" + str(run_id) + "/attempts/1/jobs?per_page=100")
    jobs = data.get("jobs")
    if (not isinstance(jobs, list) or type(data.get("total_count")) is not int
            or data["total_count"] != len(jobs) or len(jobs) > 100):
        raise EvidenceBlocked("Incomplete holding job inventory")
    for name, step_names in required.items():
        found = [job for job in jobs if isinstance(job, dict) and job.get("name") == name]
        if len(found) != 1 or found[0].get("status") != "completed" or found[0].get("conclusion") != "success":
            raise EvidenceBlocked("Required job not verified")
        if not step_names:
            continue
        steps = found[0].get("steps")
        if not isinstance(steps, list):
            raise EvidenceBlocked("Holding steps unavailable")
        for step_name in step_names:
            matching = [step for step in steps if isinstance(step, dict) and step.get("name") == step_name]
            if len(matching) != 1 or matching[0].get("status") != "completed" or matching[0].get("conclusion") != "success":
                raise EvidenceBlocked("Required step not verified")
    return jobs


def verify(reader, project, sha, request_id):
    _validate_request(project, sha, request_id)
    title = "Project Holding " + project + " deploy " + request_id
    path = ("/repos/" + REPO + "/actions/workflows/" + WORKFLOW
            + "/runs?head_sha=" + sha + "&branch=main&event=workflow_dispatch&per_page=100")
    data = reader.get(path)
    rows = data.get("workflow_runs")
    if (not isinstance(rows, list) or type(data.get("total_count")) is not int
            or data["total_count"] != len(rows) or len(rows) > 100):
        raise EvidenceBlocked("Incomplete holding run inventory")
    matches = [row for row in rows if isinstance(row, dict) and row.get("display_title") == title]
    if len(matches) != 1:
        raise EvidenceBlocked("Ambiguous holding execution")
    row = matches[0]
    _run_identity(row, sha, title)
    if row.get("status") != "completed" or row.get("conclusion") != "success":
        raise EvidenceBlocked("Unverified holding execution")
    _completed_jobs(reader, row["id"], {"plan-contract": (), "registered-holding-shell": STEPS})
    return row["id"]


def _combined_request(project, sha, run_id):
    # The protected dispatch's immutable run ID is its correlation ID.
    if type(run_id) is not int or run_id <= 0:
        raise EvidenceBlocked("Exact current run identity required")
    if (not isinstance(project, str) or len(project) > 45
            or not re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", project)
            or not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{40}", sha)):
        raise EvidenceBlocked("Exact holding execution required")
    return str(run_id)


def verify_same_run(reader, project, sha, request_id, run_id):
    """Read-only evidence for a prospective consolidated locked-domain workflow.

    This proves its prior Pages/holding jobs finished in this exact first attempt.
    It cannot authorize provider writes, substitute for live ownership checks,
    or resume a failed/ambiguous workflow. No existing workflow invokes it yet.
    """
    if request_id != _combined_request(project, sha, run_id):
        raise EvidenceBlocked("Combined request must equal its run identity")
    title = "Project Locked " + project + " reconcile " + request_id
    row = reader.get("/repos/" + REPO + "/actions/runs/" + str(run_id))
    _run_identity(row, sha, title)
    if (row["id"] != run_id or row.get("status") != "in_progress"
            or row.get("conclusion") is not None):
        raise EvidenceBlocked("Exact in-progress locked execution required")
    jobs = _completed_jobs(reader, run_id, {"plan-contract": LOCKED_PLAN_STEPS,
                           "registered-pages-reconcile-empty": PAGES_STEPS,
                           "registered-holding-shell": STEPS})
    domain = [job for job in jobs if isinstance(job, dict) and job.get("name") == "registered-domain"]
    if (len(domain) != 1 or domain[0].get("status") != "in_progress"
            or domain[0].get("conclusion") is not None):
        raise EvidenceBlocked("Exact current domain job required")
    return run_id


def verify_historical_combined_holding(reader, project, sha, request_id, run_id):
    """Observe completed prior jobs, even when a later combined phase failed.

    This is recovery evidence only; it grants no mutation authority.
    """
    if request_id != _combined_request(project, sha, run_id):
        raise EvidenceBlocked("Combined request must equal its run identity")
    title = "Project Locked " + project + " reconcile " + request_id
    row = reader.get("/repos/" + REPO + "/actions/runs/" + str(run_id))
    _run_identity(row, sha, title)
    if (row["id"] != run_id or row.get("status") != "completed"
            or row.get("conclusion") not in ("success", "failure", "cancelled", "timed_out")):
        raise EvidenceBlocked("Exact completed locked execution required")
    _completed_jobs(reader, run_id, {"plan-contract": LOCKED_PLAN_STEPS,
                    "registered-pages-reconcile-empty": PAGES_STEPS,
                    "registered-holding-shell": STEPS})
    return run_id
