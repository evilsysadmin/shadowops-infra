#!/usr/bin/env python3
"""Observe native or external scheduled Chronicles trains; never trigger or mutate.

The daily production audit must not be green solely because yesterday's
production release still serves traffic when today's train never started.
"""
from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone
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
       + "?event=schedule&per_page=10&branch=main")
EXTERNAL_URL = URL.replace("event=schedule", "event=workflow_dispatch")
EXTERNAL_TITLE = "Chronicles train · 08:00 Madrid · external-schedule"
CANARY_TITLE = "Chronicles train · 08:00 Madrid · external-canary"
PREFLIGHT_JOB = "Read-only staging admission and production inspection"
PREFLIGHT_STEP = "Validate candidate and current production without writes"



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


def _fetch_event_runs(token: str, url: str, opener, *, observation=None) -> list:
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
    total = payload.get("total_count") if isinstance(payload, dict) else None
    if (not isinstance(runs, list) or type(total) is not int or total < 0
            or len(runs) != min(total, 10)):
        raise ScheduleError("invalid scheduled workflow evidence")
    if any(not isinstance(run, dict) or type(run.get("id")) is not int
           or run["id"] <= 0 for run in runs):
        raise ScheduleError("invalid scheduled workflow identity")
    if len({run["id"] for run in runs}) != len(runs):
        raise ScheduleError("duplicate scheduled workflow evidence")
    if total > len(runs):
        if observation is None or observation.utcoffset() is None:
            raise ScheduleError("missing timezone-aware observation cutoff")
        earliest = datetime.combine(observation.astimezone(ZONE).date(),
                                    time(7, 45), tzinfo=ZONE)
        try:
            timestamps = [datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))
                          for run in runs]
            if (any(timestamp.utcoffset() is None for timestamp in timestamps)
                    or timestamps != sorted(timestamps, reverse=True)
                    or timestamps[-1] >= earliest):
                raise ValueError()
        except (KeyError, AttributeError, TypeError, ValueError):
            raise ScheduleError("scheduled workflow history truncated") from None
    return runs


def fetch_runs(token: str, *, opener=_open_no_redirect, observation=None) -> list:
    return _fetch_event_runs(token, URL, opener, observation=observation)


def fetch_external_runs(token: str, *, opener=_open_no_redirect, observation=None) -> list:
    return _fetch_event_runs(token, EXTERNAL_URL, opener, observation=observation)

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
    total = payload.get("total_count") if isinstance(payload, dict) else None
    if (not isinstance(jobs, list) or len(jobs) > 100
            or type(total) is not int or total != len(jobs)):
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


def latest_due_observation(now: datetime) -> datetime:
    """Observe the most recent elapsed Madrid audit deadline, not a future train.

    A delayed native watchdog can arrive after midnight but before 09:15.
    Use the previous local day's end in that case. Do not forgive late or
    missing trains, or let an early audit credit a future scheduled run.
    """
    if now.tzinfo is None or now.utcoffset() is None:
        raise ScheduleError("timezone-aware clock required")
    local = now.astimezone(ZONE)
    deadline = datetime.combine(local.date(), time(9, 15), tzinfo=ZONE)
    if local < deadline:
        previous_day = local.date() - timedelta(days=1)
        return datetime.combine(previous_day, time.max, tzinfo=ZONE)
    return local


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


def fetch_canary_run(run_id: int, token: str, *, opener=_open_no_redirect) -> dict:
    if not token or type(run_id) is not int or run_id <= 0:
        raise ScheduleError("invalid canary identity")
    url = f"https://api.github.com/repos/{REPO}/actions/runs/{run_id}"
    request = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + token,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ChroniclesTrainScheduleWatch/1",
    })
    payload = _read_evidence(request, opener, 256000)
    if not isinstance(payload, dict):
        raise ScheduleError("invalid canary evidence")
    return payload


def verify_canary(run_id: int, day: date, token: str, *,
                  read=fetch_canary_run, jobs=fetch_train_jobs) -> None:
    """Correlate a Cloudflare log ID with an on-time, successful read-only run."""
    run = read(run_id, token)
    if (run.get("id") != run_id or run.get("event") != "workflow_dispatch"
            or run.get("display_title") != CANARY_TITLE
            or run.get("path") != WORKFLOW or run.get("head_branch") != "main"
            or (run.get("repository") or {}).get("full_name") != REPO
            or run.get("status") != "completed" or run.get("conclusion") != "success"
            or run.get("run_attempt") != 1):
        raise ScheduleError("canary identity or conclusion unverified")
    try:
        created = datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))
        if created.tzinfo is None:
            raise ValueError()
        local = created.astimezone(ZONE)
        if local.date() != day or not time(7, 45) <= local.time() <= time(8, 15):
            raise ValueError()
    except (KeyError, ValueError, TypeError, AttributeError):
        raise ScheduleError("canary outside expected Madrid slot") from None
    records = jobs(run_id, token)
    preflight = [j for j in records if isinstance(j, dict) and j.get("name") == PREFLIGHT_JOB]
    promotion = [j for j in records if isinstance(j, dict) and j.get("name") == TRAIN_JOB]
    if (len(preflight) != 1 or len(promotion) != 1
            or preflight[0].get("status") != "completed"
            or preflight[0].get("conclusion") != "success"
            or promotion[0].get("status") != "completed"
            or promotion[0].get("conclusion") != "skipped"):
        raise ScheduleError("canary job evidence unverified")
    steps = preflight[0].get("steps")
    if not isinstance(steps, list) or not any(
            isinstance(step, dict) and step.get("name") == PREFLIGHT_STEP
            and step.get("status") == "completed" and step.get("conclusion") == "success"
            for step in steps):
        raise ScheduleError("canary preflight step unverified")


def canary_main() -> int:
    try:
        if (os.environ.get("GITHUB_REPOSITORY") != REPO
                or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
                or os.environ.get("GITHUB_REF") != "refs/heads/main"):
            raise ScheduleError("manual main only")
        run_id = int(os.environ.get("CANARY_RUN_ID", ""))
        day = date.fromisoformat(os.environ.get("CANARY_MADRID_DAY", ""))
        verify_canary(run_id, day, os.environ.get("GH_TOKEN", ""))
    except (ScheduleError, urllib.error.URLError, ValueError, TypeError,
            OSError, TimeoutError, AttributeError):
        print("CHRONICLES_SCHEDULER_CANARY_UNVERIFIED", file=sys.stderr)
        return 1
    print(f"CHRONICLES_SCHEDULER_CANARY_VERIFIED run={run_id} madrid_day={day.isoformat()}")
    return 0


def main() -> int:
    try:
        if (os.environ.get("GITHUB_REPOSITORY") != REPO
                or os.environ.get("GITHUB_EVENT_NAME") != "schedule"
                or os.environ.get("GITHUB_REF") != "refs/heads/main"):
            raise ScheduleError("scheduled audit main only")
        token = os.environ.get("GH_TOKEN", "")
        observation = latest_due_observation(datetime.now(timezone.utc))
        print(f"CHRONICLES_TRAIN_SCHEDULE_OBSERVATION madrid_day={observation.date().isoformat()}", flush=True)
        native = fetch_runs(token, observation=observation)
        external = fetch_external_runs(token, observation=observation)
        run_id = completed_train_today(native + external, observation)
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
    raise SystemExit(canary_main() if sys.argv[1:] == ["--verify-canary"] else main())
