#!/usr/bin/env python3
"""Read-only Cloudflare guard: never overwrite an existing scheduler Worker."""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request

SCRIPT_NAME = "shadowops-chronicles-production-scheduler"
ACCOUNT_RE = re.compile(r"[0-9a-f]{32}\Z")
API_ROOT = "https://api.cloudflare.com/client/v4/accounts"
UUID_RE = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")


class OccupancyError(RuntimeError):
    pass


class RejectRedirects(urllib.request.HTTPRedirectHandler):
    """Never forward a bearer token to a redirected provider URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def open_no_redirect(req, *, timeout):
    return urllib.request.build_opener(RejectRedirects()).open(req, timeout=timeout)


def safe_http_reason(exc: urllib.error.HTTPError) -> str:
    """Expose only fixed status classes, never provider messages or bodies."""
    status = exc.code
    if type(status) is not int or not 100 <= status <= 599:
        return "reason=invalid-http-status"
    reason = (
        "authentication-or-scope" if status in (401, 403)
        else "bad-request" if status == 400
        else "not-found" if status == 404
        else "rate-limited" if status == 429
        else "provider-unavailable" if status >= 500
        else "redirect-rejected" if 300 <= status <= 399
        else "unexpected-http-status"
    )
    return f"http_status={status} reason={reason}"


def worker_occupancy(account_id: str, token: str, *, opener=open_no_redirect) -> str:
    """Read exact-name occupancy without downloading or logging Worker contents."""
    if not isinstance(account_id, str) or not ACCOUNT_RE.fullmatch(account_id):
        raise OccupancyError("invalid Cloudflare account identifier")
    if not isinstance(token, str) or not token.strip():
        raise OccupancyError("missing Cloudflare API token")
    url = f"{API_ROOT}/{account_id}/workers/scripts/{SCRIPT_NAME}"
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "User-Agent": "ShadowOpsChroniclesSchedulerPreflight/1",
        },
    )
    try:
        with opener(req, timeout=15) as response:
            # Any successful lookup means the script name is already claimed.
            # No need to inspect or log script contents.
            if response.geturl() != url:
                raise OccupancyError("unexpected Cloudflare response origin")
            return "present"
    except urllib.error.HTTPError as exc:
        # A 404 means the exact-name Worker is not present. Other statuses
        # (including auth, rate-limit or provider outage) fail closed.
        if exc.geturl() != url:
            raise OccupancyError("Cloudflare Worker occupancy cannot be verified reason=unexpected-origin") from None
        if exc.code != 404:
            raise OccupancyError("Cloudflare Worker occupancy cannot be verified " +
                                 safe_http_reason(exc)) from None
        return "absent"


def assert_worker_absent(account_id: str, token: str, *, opener=open_no_redirect) -> None:
    """First installation remains fail-closed when the name is occupied."""
    if worker_occupancy(account_id, token, opener=opener) != "absent":
        raise OccupancyError("scheduler Worker already exists; deployment refused")


def active_deployment(account_id: str, token: str, *, opener=open_no_redirect) -> tuple[str, str]:
    """Inspect the current, single-version deployment; never accept a traffic split."""
    if not isinstance(account_id, str) or not ACCOUNT_RE.fullmatch(account_id):
        raise OccupancyError("invalid Cloudflare account identifier")
    if not isinstance(token, str) or not token.strip():
        raise OccupancyError("missing Cloudflare API token")
    url = f"{API_ROOT}/{account_id}/workers/scripts/{SCRIPT_NAME}/deployments"
    req = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}", "Accept": "application/json",
        "User-Agent": "ShadowOpsChroniclesSchedulerPreflight/1",
    }, method="GET")
    with opener(req, timeout=15) as response:
        if response.status != 200 or response.geturl() != url:
            raise OccupancyError("unexpected Cloudflare deployment evidence")
        raw = response.read(262145)
    if len(raw) > 262144:
        raise OccupancyError("Cloudflare deployment evidence too large")
    try:
        payload = json.loads(raw)
        if payload["success"] is not True:
            raise ValueError()
        latest = payload["result"]["deployments"][0]
        deployment_id = latest["id"]
        versions = latest["versions"]
        if latest["strategy"] != "percentage" or len(versions) != 1:
            raise ValueError()
        version_id = versions[0]["version_id"]
        if (not UUID_RE.fullmatch(deployment_id) or not UUID_RE.fullmatch(version_id)
                or versions[0]["percentage"] != 100):
            raise ValueError()
    except (KeyError, IndexError, TypeError, ValueError, AttributeError):
        raise OccupancyError("invalid or split Cloudflare deployment evidence") from None
    return deployment_id, version_id


def require_deployment(account_id: str, token: str, expected: str) -> tuple[str, str]:
    if not isinstance(expected, str) or not UUID_RE.fullmatch(expected):
        raise OccupancyError("expected deployment ID required")
    actual = active_deployment(account_id, token)
    if actual[0] != expected:
        raise OccupancyError("active deployment changed; update refused")
    return actual


def require_canary_secret(account_id: str, token: str, *, opener=open_no_redirect) -> None:
    """Check the binding's metadata, not its value or GitHub permissions."""
    if not isinstance(account_id, str) or not ACCOUNT_RE.fullmatch(account_id):
        raise OccupancyError("invalid Cloudflare account identifier")
    if not isinstance(token, str) or not token.strip():
        raise OccupancyError("missing Cloudflare API token")
    url = f"{API_ROOT}/{account_id}/workers/scripts/{SCRIPT_NAME}/secrets/GH_ACTIONS_TOKEN"
    req = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}", "Accept": "application/json",
        "User-Agent": "ShadowOpsChroniclesSchedulerPreflight/1",
    }, method="GET")
    with opener(req, timeout=15) as response:
        if response.status != 200 or response.geturl() != url:
            raise OccupancyError("unexpected secret metadata origin")
        raw = response.read(16385)
    if len(raw) > 16384:
        raise OccupancyError("secret metadata too large")
    try:
        data = json.loads(raw)
        row = data["result"]
        if (data["success"] is not True or row["name"] != "GH_ACTIONS_TOKEN"
                or row["type"] != "secret_text"):
            raise ValueError()
    except (KeyError, TypeError, ValueError, AttributeError):
        raise OccupancyError("required scheduler secret binding not verified") from None


def verify_mode(account_id: str, token: str, mode: str, *,
                opener=open_no_redirect, deployment=active_deployment) -> tuple[str, str]:
    """Verify provider settings, never emit binding values or response bodies."""
    if mode not in ("disabled", "canary"):
        raise OccupancyError("invalid scheduler mode")
    if not isinstance(account_id, str) or not ACCOUNT_RE.fullmatch(account_id):
        raise OccupancyError("invalid Cloudflare account identifier")
    if not isinstance(token, str) or not token.strip():
        raise OccupancyError("missing Cloudflare API token")
    before = deployment(account_id, token, opener=opener)
    url = f"{API_ROOT}/{account_id}/workers/scripts/{SCRIPT_NAME}/settings"
    req = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}", "Accept": "application/json",
        "User-Agent": "ShadowOpsChroniclesSchedulerPreflight/1",
    }, method="GET")
    with opener(req, timeout=15) as response:
        if response.status != 200 or response.geturl() != url:
            raise OccupancyError("unexpected scheduler settings origin")
        raw = response.read(262145)
    if len(raw) > 262144:
        raise OccupancyError("scheduler settings evidence too large")
    try:
        data = json.loads(raw)
        bindings = data["result"]["bindings"]
        if data["success"] is not True or not isinstance(bindings, list):
            raise ValueError()
        for name, expected in (("SCHEDULER_ENABLED", "true" if mode == "canary" else "false"),
                               ("SCHEDULER_DRY_RUN", "true")):
            rows = [b for b in bindings if isinstance(b, dict) and b.get("name") == name]
            if len(rows) != 1 or rows[0].get("type") != "plain_text" or rows[0].get("text") != expected:
                raise ValueError()
        if mode == "canary":
            rows = [b for b in bindings if isinstance(b, dict) and b.get("name") == "GH_ACTIONS_TOKEN"]
            if len(rows) != 1 or rows[0].get("type") != "secret_text":
                raise ValueError()
    except (KeyError, TypeError, ValueError, AttributeError):
        raise OccupancyError("scheduler mode or binding evidence unverified") from None
    after = deployment(account_id, token, opener=opener)
    if before != after:
        raise OccupancyError("active deployment changed during mode verification")
    return after


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args not in ([], ["--inspect"], ["--inspect-deployment"], ["--require-deployment"], ["--require-canary-secret"], ["--verify-disabled"], ["--verify-canary"]):
        print("CHRONICLES_SCHEDULER_OCCUPANCY_BLOCKED invalid operation", file=sys.stderr)
        return 64
    account_id = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")
    token = os.environ.get("CLOUDFLARE_API_TOKEN", "")
    try:
        if args in (["--verify-disabled"], ["--verify-canary"]):
            mode = "disabled" if args == ["--verify-disabled"] else "canary"
            deployment, version = verify_mode(account_id, token, mode)
            print(f"CHRONICLES_SCHEDULER_MODE_VERIFIED mode={mode} deployment={deployment} version={version}")
            return 0
        if args == ["--require-canary-secret"]:
            require_canary_secret(account_id, token)
            print("CHRONICLES_SCHEDULER_CANARY_SECRET_PRESENT")
            return 0
        if args in (["--inspect-deployment"], ["--require-deployment"]):
            deployment, version = (active_deployment(account_id, token)
                if args == ["--inspect-deployment"] else require_deployment(
                    account_id, token, os.environ.get("EXPECTED_DEPLOYMENT_ID", "")))
            print(f"CHRONICLES_SCHEDULER_ACTIVE deployment={deployment} version={version}")
            return 0
        if args:
            state = worker_occupancy(account_id, token)
            print("CHRONICLES_SCHEDULER_NAME_" + state.upper())
            return 0
        assert_worker_absent(account_id, token)
    except (OccupancyError, urllib.error.URLError, TimeoutError, OSError) as exc:
        # Only emit our own safe reason, never a token or provider response body.
        if isinstance(exc, OccupancyError):
            label = str(exc)
        elif isinstance(exc, urllib.error.HTTPError):
            label = "Cloudflare lookup unavailable " + safe_http_reason(exc)
        else:
            label = "Cloudflare lookup unavailable reason=transport"
        print("CHRONICLES_SCHEDULER_OCCUPANCY_BLOCKED " + label, file=sys.stderr)
        return 1
    print("CHRONICLES_SCHEDULER_NAME_AVAILABLE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
