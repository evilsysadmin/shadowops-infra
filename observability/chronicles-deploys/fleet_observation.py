"""Optional read-only pull of the latest trusted Infra fleet observation artifact."""
import io
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime

REPO = "evilsysadmin/shadowops-infra"
API = "https://api.github.com/repos/" + REPO
WORKFLOW = "project-release-observation.yml"
FRESH_SECONDS = 86400
INTERVAL = 900
MAX_JSON = 256 * 1024
MAX_ZIP = 1024 * 1024
COUNTS = ("attempts", "retries", "recovered", "unavailable")
REASONS = {"github-upstream-unavailable", "source-ci-pending", "source-superseded",
           "source-read-credential-missing", "strict-source-evidence-unavailable"}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def open_exact(request, *, timeout=15):
    return urllib.request.build_opener(NoRedirect()).open(request, timeout=timeout)


def api_request(path, token):
    if not token:
        raise ValueError("Fleet collection requires a read-only GitHub token")
    return urllib.request.Request(API + path, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + token,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ShadowOps-Fleet-Observation/1",
    })


def read_exact(request, limit, opener):
    with opener(request, timeout=15) as response:
        if response.status != 200 or response.geturl() != request.full_url:
            raise ValueError("Unverified response")
        raw = response.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Response exceeds byte budget")
    return raw


def api_json(path, token, opener):
    result = json.loads(read_exact(api_request(path, token), MAX_JSON, opener))
    if not isinstance(result, dict):
        raise ValueError("Invalid API object")
    return result


def trusted_run(run):
    if not isinstance(run, dict):
        return False
    return (run.get("head_branch") == "main" and run.get("path") == ".github/workflows/" + WORKFLOW
            and run.get("event") in {"push", "workflow_dispatch", "schedule"}
            and run.get("status") == "completed"
            and all(isinstance(run.get(key), dict) and run[key].get("full_name") == REPO
                    for key in ("repository", "head_repository"))
            and all(type(run.get(key)) is int and run[key] > 0 for key in ("id", "run_attempt")))


def signed_storage(url):
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    if (parsed.scheme != "https" or parsed.username or parsed.password
            or parsed.port not in (None, 443) or parsed.fragment
            or not any(host.endswith(suffix) for suffix in
                       (".blob.core.windows.net", ".actions.githubusercontent.com"))):
        raise ValueError("Untrusted artifact storage redirect")
    return url


def download(artifact_id, token, opener):
    request = api_request(f"/actions/artifacts/{artifact_id}/zip", token)
    try:
        # GitHub's authenticated endpoint returns a short-lived signed URL.
        with opener(request, timeout=15):
            raise ValueError("Expected artifact redirect")
    except urllib.error.HTTPError as exc:
        try:
            if exc.code != 302 or not exc.headers or not exc.headers.get("Location"):
                raise ValueError("Artifact download unavailable") from None
            url = signed_storage(exc.headers["Location"])
        finally:
            exc.close()
    # Do not forward Authorization or follow additional redirects.
    raw = read_exact(urllib.request.Request(url), MAX_ZIP, opener)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        if (len(entries) != 1 or entries[0].filename != "fleet-release-report.json"
                or entries[0].file_size > MAX_JSON or entries[0].is_dir()):
            raise ValueError("Unexpected report archive")
        with archive.open(entries[0]) as stream:
            body = stream.read(MAX_JSON + 1)
        if len(body) > MAX_JSON:
            raise ValueError("Report exceeds byte budget")
    return json.loads(body)


def report_samples(report):
    if (not isinstance(report, dict) or report.get("schema_version") != 1
            or report.get("mode") != "read-only" or report.get("publish_authorized") is not False
            or report.get("deployment") != "not-verified"):
        raise ValueError("Invalid advisory report")
    rows = report.get("projects")
    if not isinstance(rows, list) or not 1 <= len(rows) <= 25:
        raise ValueError("Invalid report project count")
    result = []
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Invalid project")
        name = row.get("project")
        if (not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", name)
                or name in seen or row.get("publish_authorized") is not False):
            raise ValueError("Invalid advisory project identity")
        seen.add(name)
        reason = row.get("reason")
        if row.get("status") == "blocked":
            label = reason if isinstance(reason, str) and reason in REASONS else "other"
            result.append(f'shadowops_fleet_source_blocked{{project="{name}",reason="{label}"}} 1')
        else:
            result.append(f'shadowops_fleet_source_blocked{{project="{name}",reason="none"}} 0')
        counts = row.get("github_transport")
        if counts is None:
            continue
        if (not isinstance(counts, dict) or set(counts) != set(COUNTS)
                or any(type(counts[key]) is not int or not 0 <= counts[key] <= 10000 for key in COUNTS)
                or counts["retries"] > counts["attempts"]
                or counts["recovered"] > counts["retries"]
                or counts["unavailable"] > counts["attempts"]):
            raise ValueError("Invalid transport counters")
        for key in COUNTS:
            result.append(f'shadowops_fleet_github_{key}{{project="{name}"}} {counts[key]}')
    return "\n".join(result) + "\n"


def fetch_snapshot(token, *, cached=None, opener=open_exact):
    runs = api_json(f"/actions/workflows/{WORKFLOW}/runs?branch=main&status=completed&per_page=10",
                    token, opener).get("workflow_runs")
    if not isinstance(runs, list) or len(runs) > 10:
        raise ValueError("Invalid workflow inventory")
    candidates = [run for run in runs if trusted_run(run)]
    if not candidates:
        raise ValueError("No trusted completed observation")
    run = max(candidates, key=lambda row: (row["id"], row["run_attempt"]))
    if run.get("conclusion") not in {"success", "failure"}:
        raise ValueError("Latest observation did not finish")
    date = datetime.fromisoformat(run["updated_at"].replace("Z", "+00:00"))
    if date.tzinfo is None:
        raise ValueError("Missing observation timezone")
    key = (run["id"], run["run_attempt"])
    if cached is not None and cached[0] == key:
        return cached
    name = f"fleet-release-observation-{key[0]}-{key[1]}"
    artifacts = api_json(f"/actions/runs/{key[0]}/artifacts?per_page=100", token, opener).get("artifacts")
    if not isinstance(artifacts, list) or len(artifacts) > 100:
        raise ValueError("Invalid artifact inventory")
    matches = [item for item in artifacts if isinstance(item, dict) and item.get("name") == name]
    if len(matches) != 1:
        raise ValueError("Missing exact observation artifact")
    item = matches[0]
    if (item.get("expired") is not False or type(item.get("id")) is not int or item["id"] <= 0
            or type(item.get("size_in_bytes")) is not int or not 0 < item["size_in_bytes"] <= MAX_ZIP):
        raise ValueError("Invalid observation artifact metadata")
    samples = report_samples(download(item["id"], token, opener))
    return key, date.timestamp(), samples


class FleetState:
    def __init__(self):
        self.lock = threading.Lock()
        self.snapshot = None
        self.ok = False

    def poll(self, token, *, fetch=fetch_snapshot):
        try:
            snapshot = fetch(token, cached=self.snapshot)
        except (ValueError, KeyError, TypeError, AttributeError, OSError, zipfile.BadZipFile, RuntimeError) as exc:
            # Never log signed URLs, report bodies or authorization.
            print("fleet observation poll failed (" + type(exc).__name__ + ")", flush=True)
            with self.lock:
                self.ok = False
            return False
        with self.lock:
            self.snapshot = snapshot
            self.ok = True
        return True

    def metrics(self, now=None):
        now = time.time() if now is None else now
        with self.lock:
            fresh = self.ok and self.snapshot is not None and 0 <= now - self.snapshot[1] <= FRESH_SECONDS
            output = f"# TYPE shadowops_fleet_collector_up gauge\nshadowops_fleet_collector_up {int(self.ok)}\n"
            output += f"# TYPE shadowops_fleet_observation_fresh gauge\nshadowops_fleet_observation_fresh {int(fresh)}\n"
            if self.snapshot is not None:
                output += "# TYPE shadowops_fleet_observation_timestamp_seconds gauge\n"
                output += f"shadowops_fleet_observation_timestamp_seconds {int(self.snapshot[1])}\n"
            if fresh:
                for key in COUNTS:
                    output += f"# TYPE shadowops_fleet_github_{key} gauge\n"
                output += "# TYPE shadowops_fleet_source_blocked gauge\n" + self.snapshot[2]
            return output
