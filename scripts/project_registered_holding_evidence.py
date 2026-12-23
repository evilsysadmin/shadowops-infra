"""Bounded read-only proof of an exact registered holding workflow run."""
import json
import re
import urllib.error
import urllib.request

from project_staging_protection import NoRedirect

REPO = "evilsysadmin/shadowops-infra"
WORKFLOW = "project-onboarding.yml"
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
                r"(?:workflows/project-onboarding\.yml/runs\?head_sha=[a-f0-9]{40}&branch=main&event=workflow_dispatch&per_page=100|runs/[1-9][0-9]*/attempts/1/jobs\?per_page=100)", path):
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


def verify(reader, project, sha, request_id):
    if (not isinstance(project, str) or len(project) > 45
            or not re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", project)
            or not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{40}", sha)
            or not isinstance(request_id, str) or not re.fullmatch(r"[a-f0-9]{32}", request_id)):
        raise EvidenceBlocked("Exact holding execution required")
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
    if (row.get("head_sha") != sha or row.get("head_branch") != "main"
            or row.get("event") != "workflow_dispatch" or row.get("status") != "completed"
            or row.get("conclusion") != "success" or row.get("run_attempt") != 1
            or not isinstance(row.get("actor"), dict) or row["actor"].get("login") != "evilsysadmin"
            or not isinstance(row.get("head_repository"), dict) or row["head_repository"].get("full_name") != REPO
            or row.get("path") not in (".github/workflows/" + WORKFLOW,
                                       ".github/workflows/" + WORKFLOW + "@refs/heads/main")
            or type(row.get("id")) is not int or row["id"] <= 0):
        raise EvidenceBlocked("Unverified holding execution")
    data = reader.get("/repos/" + REPO + "/actions/runs/" + str(row["id"]) + "/attempts/1/jobs?per_page=100")
    jobs = data.get("jobs")
    if (not isinstance(jobs, list) or type(data.get("total_count")) is not int
            or data["total_count"] != len(jobs) or len(jobs) > 100):
        raise EvidenceBlocked("Incomplete holding job inventory")
    for name in ("plan-contract", "registered-holding-shell"):
        found = [job for job in jobs if isinstance(job, dict) and job.get("name") == name]
        if len(found) != 1 or found[0].get("status") != "completed" or found[0].get("conclusion") != "success":
            raise EvidenceBlocked("Holding job not verified")
    steps = found[0].get("steps")
    if not isinstance(steps, list):
        raise EvidenceBlocked("Holding steps unavailable")
    for name in STEPS:
        matching = [step for step in steps if isinstance(step, dict) and step.get("name") == name]
        if len(matching) != 1 or matching[0].get("status") != "completed" or matching[0].get("conclusion") != "success":
            raise EvidenceBlocked("Holding step not verified")
    return row["id"]
