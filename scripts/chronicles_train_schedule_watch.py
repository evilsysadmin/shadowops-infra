#!/usr/bin/env python3
"""Observe native or external scheduled Chronicles trains; never trigger or mutate.

The daily production audit must not be green solely because yesterday's
production release still serves traffic when today's train never started.
"""
from __future__ import annotations

from datetime import datetime, time, timezone
import json
import os
import sys
import time as timing
import urllib.error
import urllib.request
from zoneinfo import ZoneInfo

from chronicles_source_ci import RejectGithubRedirects

REPO = "evilsysadmin/shadowops-infra"
WORKFLOW = ".github/workflows/chronicles-production-train.yml"
ZONE = ZoneInfo("Europe/Madrid")
URL = ("https://api.github.com/repos/" + REPO
       + "/actions/workflows/chronicles-production-train.yml/runs"
       + "?event=schedule&per_page=10")
EXTERNAL_URL = URL.replace("event=schedule", "event=workflow_dispatch")
EXTERNAL_TITLE = "Chronicles train · 08:00 Madrid · external-schedule"



class ScheduleError(RuntimeError):
    pass


def _open_no_redirect(request, *, timeout):
    return urllib.request.build_opener(RejectGithubRedirects()).open(
        request, timeout=timeout)


def _read_evidence(request, opener, limit: int, *, sleep=timing.sleep):
    # A watchdog should distinguish a failed train from a transient failure
    # to read its evidence. Retry authenticated GETs only, never mutations.
    for attempt in range(3):
        try:
            with opener(request, timeout=15) as response:
                if response.status != 200 or response.geturl() != request.full_url:
                    raise ScheduleError("unexpected workflow evidence origin")
                raw = response.read(limit + 1)
            if len(raw) > limit:
                raise ScheduleError("workflow evidence too large")
            return json.loads(raw)
        except (urllib.error.URLError, TimeoutError) as exc:
            code = exc.code if isinstance(exc, urllib.error.HTTPError) else None
            retryable = code is None or code == 429 or 500 <= code <= 599
            if not retryable or attempt == 2:
                raise ScheduleError("provider evidence unavailable") from None
            sleep(2 ** attempt)


def _fetch_event_runs(token: str, url: str, opener) -> list:
    if not token:
        raise ScheduleError("missing read-only GitHub token")
    request = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + token,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ChroniclesTrainScheduleWatch/1",
    })
    payload = _read_evidence(request, opener, 256000)
    runs = payload.get("workflow_runs") if isinstance(payload, dict) else None
    if not isinstance(runs, list) or len(runs) > 10:
        raise ScheduleError("invalid scheduled workflow evidence")
    return runs


def fetch_runs(token: str, *, opener=_open_no_redirect) -> list:
    return _fetch_event_runs(token, URL, opener)


def fetch_external_runs(token: str, *, opener=_open_no_redirect) -> list:
    return _fetch_event_runs(token, EXTERNAL_URL, opener)

TRAIN_JOB = "Admit staging, promote API, promote Pages, verify public release"
TRAIN_STEP = "Promote only admitted source, stop if API/Pages fail"


def fetch_train_jobs(run_id: int, token: str, *, opener=_open_no_redirect) -> list:
    """Read the actual jobs, not just the overall workflow conclusion."""
    if not token or type(run_id) is not int or run_id <= 0:
        raise ScheduleError("invalid run evidence request")
    url = (f"https://api.github.com/repos/{REPO}/actions/runs/"
           f"{run_id}/jobs?per_page=100")
    request = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + token,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ChroniclesTrainScheduleWatch/1",
    })
    payload = _read_evidence(request, opener, 512000)
    jobs = payload.get("jobs") if isinstance(payload, dict) else None
    if (not isinstance(jobs, list) or len(jobs) > 100
            or payload.get("total_count", 0) > 100):
        raise ScheduleError("incomplete child-job evidence")
    return jobs


def train_job_succeeded(jobs: list) -> bool:
    """Only a successful *executed* promotion step proves the train ran."""
    candidates = [job for job in jobs if isinstance(job, dict)
                  and job.get("name") == TRAIN_JOB]
    if len(candidates) != 1:
        return False
    job = candidates[0]
    if job.get("status") != "completed" or job.get("conclusion") != "success":
        return False
    steps = job.get("steps")
    return isinstance(steps, list) and any(
        isinstance(step, dict)
        and step.get("name") == TRAIN_STEP
        and step.get("status") == "completed"
        and step.get("conclusion") == "success" for step in steps
    )


def latest_scheduled_run(runs: list, now: datetime) -> dict | None:
    """Select today's latest native or explicitly marked external train."""
    if now.tzinfo is None or now.utcoffset() is None:
        raise ScheduleError("timezone-aware clock required")
    local = now.astimezone(ZONE)
    earliest = datetime.combine(local.date(), time(7, 45), tzinfo=ZONE)
    latest = None
    for run in runs:
        if not isinstance(run, dict):
            continue
        run_id = run.get("id")
        if (type(run_id) is not int or run_id <= 0
                or not (
                    run.get("event") == "schedule"
                    or (run.get("event") == "workflow_dispatch"
                        and run.get("display_title") == EXTERNAL_TITLE)
                )
                or run.get("path") != WORKFLOW
                or run.get("head_branch") != "main"
                or (run.get("repository") or {}).get("full_name") != REPO):
            continue
        try:
            created = datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))
        except (KeyError, AttributeError, TypeError, ValueError):
            continue
        if created.tzinfo is None:
            continue
        timestamp = created.astimezone(ZONE)
        # External dispatches must originate close to the 08:00 Madrid slot,
        # never mistake an afternoon manual hotfix for the daily release train.
        if run.get("event") == "workflow_dispatch" and timestamp.time() > time(8, 15):
            continue
        if earliest <= timestamp <= local:
            if latest is None or (timestamp, run_id) > (latest[0], latest[1]["id"]):
                latest = (timestamp, run)
    return latest[1] if latest else None


def scheduled_today(runs: list, now: datetime) -> int | None:
    """Backward-compatible existence check for contract consumers."""
    run = latest_scheduled_run(runs, now)
    return run["id"] if run is not None else None


def completed_train_today(runs: list, now: datetime) -> int:
    """A past healthy production build cannot mask a failed/stalled train."""
    run = latest_scheduled_run(runs, now)
    if run is None:
        raise ScheduleError("NOT_OBSERVED")
    if run.get("status") != "completed":
        raise ScheduleError("INCOMPLETE")
    if run.get("conclusion") != "success":
        raise ScheduleError("FAILED")
    # GitHub's native cron may start hours late. A green afternoon deploy
    # proves delivery, not that the 08:00 Madrid scheduling SLO was met.
    # A later successful duplicate must not invalidate an on-time trigger.
    local = now.astimezone(ZONE)
    deadline = datetime.combine(local.date(), time(8, 15), tzinfo=ZONE)
    if latest_scheduled_run(runs, min(local, deadline)) is None:
        raise ScheduleError("LATE")
    return run["id"]


def main() -> int:
    try:
        if (os.environ.get("GITHUB_REPOSITORY") != REPO
                or os.environ.get("GITHUB_EVENT_NAME") != "schedule"
                or os.environ.get("GITHUB_REF") != "refs/heads/main"):
            raise ScheduleError("scheduled audit main only")
        token = os.environ.get("GH_TOKEN", "")
        run_id = completed_train_today(fetch_runs(token) + fetch_external_runs(token),
                                       datetime.now(timezone.utc))
        if not train_job_succeeded(fetch_train_jobs(run_id, token)):
            raise ScheduleError("JOB_NOT_SUCCESSFUL")
    except (ScheduleError, urllib.error.URLError, ValueError, TypeError,
            OSError, TimeoutError) as exc:
        # Only emit known states, never raw provider errors or responses.
        state = (str(exc) if isinstance(exc, ScheduleError)
                 and str(exc) in {"NOT_OBSERVED", "INCOMPLETE", "FAILED", "LATE", "JOB_NOT_SUCCESSFUL"}
                 else "EVIDENCE_UNAVAILABLE")
        print("CHRONICLES_TRAIN_SCHEDULE_" + state, file=sys.stderr)
        return 1
    print("CHRONICLES_TRAIN_SCHEDULE_SUCCESS run=" + str(run_id))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
