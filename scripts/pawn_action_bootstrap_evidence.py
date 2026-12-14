"""Read-only GitHub evidence for a freshly bootstrapped Pawn Action holding shell."""
import json
import re
import urllib.error
import urllib.parse
import urllib.request

from pawn_action_locked_pages_deploy import NoRedirect

REPO = "evilsysadmin/shadowops-infra"
WORKFLOW = "pawn-action-locked-pages-deploy.yml"
JOB = "Pawn Action · manual deploy ONLY the deny-all holding Worker"
CONTRACTS = "Pawn Action · locked shell deploy offline contracts"
STEPS = (
    "Build and verify exactly three fail-closed shell files",
    "Reconcile only the dedicated empty Pages project",
    "Recheck Infra main, empty Pages inventory, independent write token",
    "Deploy the verified deny-all Worker; NO game or custom domain",
    "Verify live pages.dev alias denies ALL protected paths",
    "Attach exact staging domain to newly deployed locked shell",
    "Verify canonical locked HTTPS after DNS and TLS propagation",
)


class EvidenceError(ValueError):
    pass


class Reader:
    def __init__(self, token):
        if not token:
            raise EvidenceError("Infra Actions read credential required")
        self.token = token

    def get(self, path):
        if not re.fullmatch(r"/repos/evilsysadmin/shadowops-infra/actions/(?:workflows/pawn-action-locked-pages-deploy\.yml/runs\?head_sha=[a-f0-9]{40}&branch=main&event=workflow_dispatch&per_page=100|runs/[1-9][0-9]*/attempts/1/jobs\?per_page=100)", path):
            raise EvidenceError("Unsafe Infra Actions evidence path")
        req = urllib.request.Request("https://api.github.com" + path, headers={
            "Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"})
        try:
            with urllib.request.build_opener(NoRedirect()).open(req, timeout=20) as res:
                raw = res.read(2_000_001)
                if res.status != 200 or len(raw) > 2_000_000:
                    raise EvidenceError("Infra Actions response unverified")
            return json.loads(raw)
        except (urllib.error.URLError, OSError, UnicodeError, ValueError):
            raise EvidenceError("Infra Actions evidence unavailable") from None


def verify(reader, sha):
    if not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{40}", sha):
        raise EvidenceError("Exact holding Infra SHA required")
    query = urllib.parse.urlencode({"head_sha": sha, "branch": "main", "event": "workflow_dispatch", "per_page": 100})
    data = reader.get(f"/repos/{REPO}/actions/workflows/{WORKFLOW}/runs?" + query)
    rows = data.get("workflow_runs") if isinstance(data, dict) else None
    count = data.get("total_count") if isinstance(data, dict) else None
    if not isinstance(rows, list) or type(count) is not int or count != len(rows) or count > 100:
        raise EvidenceError("Infra bootstrap run inventory incomplete")
    matches = []
    for row in rows:
        if not (isinstance(row, dict) and row.get("head_sha") == sha
                and row.get("head_branch") == "main" and row.get("event") == "workflow_dispatch"
                and row.get("status") == "completed" and row.get("conclusion") == "success"
                and row.get("run_attempt") == 1 and isinstance(row.get("actor"), dict)
                and row["actor"].get("login") == "evilsysadmin"
                and isinstance(row.get("head_repository"), dict)
                and row["head_repository"].get("full_name") == REPO
                and row.get("path") in (".github/workflows/" + WORKFLOW,
                                         ".github/workflows/" + WORKFLOW + "@refs/heads/main")
                and type(row.get("id")) is int and row["id"] > 0):
            continue
        jobs_data = reader.get(f"/repos/{REPO}/actions/runs/{row['id']}/attempts/1/jobs?per_page=100")
        jobs = jobs_data.get("jobs") if isinstance(jobs_data, dict) else None
        total = jobs_data.get("total_count") if isinstance(jobs_data, dict) else None
        if not isinstance(jobs, list) or type(total) is not int or total != len(jobs) or total > 100:
            raise EvidenceError("Infra bootstrap job inventory incomplete")
        selected = [j for j in jobs if isinstance(j, dict) and j.get("name") == JOB]
        contracts = [j for j in jobs if isinstance(j, dict) and j.get("name") == CONTRACTS]
        if len(selected) != 1 or len(contracts) != 1:
            continue
        if any(j.get("status") != "completed" or j.get("conclusion") != "success" for j in (selected[0], contracts[0])):
            continue
        steps = selected[0].get("steps")
        if not isinstance(steps, list):
            raise EvidenceError("Infra bootstrap step inventory missing")
        if all(len(found := [s for s in steps if isinstance(s, dict) and s.get("name") == name]) == 1
               and found[0].get("status") == "completed" and found[0].get("conclusion") == "success"
               for name in STEPS):
            matches.append(row["id"])
    if len(matches) != 1:
        raise EvidenceError("Exactly one verified bootstrap execution required")
    return matches[0]
