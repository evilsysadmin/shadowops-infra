"""Bounded retry policy for authenticated GitHub GET evidence reads.

Callers retain route allowlists, redirect blockers and response validation.
Never use this helper for dispatches, uploads or other mutations.
"""
import random
import sys
import time
import urllib.error
import urllib.parse
from email.utils import parsedate_to_datetime
from dataclasses import dataclass, asdict

TRANSIENT = frozenset({429, 502, 503, 504})
MAX_ATTEMPTS = 5
MAX_DELAY = 30


class GithubUpstreamUnavailable(OSError):
    """No usable response after bounded transient retries."""


@dataclass
class GithubReadMetrics:
    """Process-local low-cardinality transport counters, not admission evidence."""
    attempts: int = 0
    retries: int = 0
    recovered: int = 0
    unavailable: int = 0

    def snapshot(self):
        return asdict(self)


def _retry_after(headers):
    raw = headers.get("Retry-After") if headers else None
    if not raw:
        return 0
    try:
        if raw.isascii() and raw.isdecimal():
            return int(raw)
        return max(0, parsedate_to_datetime(raw).timestamp() - time.time())
    except (ValueError, TypeError, OverflowError, OSError):
        return 0


def open_github_get(opener, request, *, timeout=20, metrics=None):
    url = urllib.parse.urlsplit(request.full_url)
    if (request.get_method() != "GET" or url.scheme != "https"
            or url.netloc != "api.github.com"):
        raise ValueError("Only exact GitHub API HTTPS GET requests may be retried")
    for attempt in range(1, MAX_ATTEMPTS + 1):
        if metrics is not None:
            metrics.attempts += 1
        try:
            response = opener.open(request, timeout=timeout)
            if metrics is not None and attempt > 1:
                metrics.recovered += 1
            return response
        except urllib.error.HTTPError as exc:
            if exc.code not in TRANSIENT:
                raise
            delay = max(2 ** attempt + random.uniform(0, 2),
                        _retry_after(exc.headers))
            status = exc.code
            exc.close()
            if attempt == MAX_ATTEMPTS or delay > MAX_DELAY:
                if metrics is not None:
                    metrics.unavailable += 1
                message = f"GITHUB_UPSTREAM_UNAVAILABLE HTTP {status} attempts={attempt}"
                print(message, file=sys.stderr)
                raise GithubUpstreamUnavailable(message) from None
            print(f"GITHUB_UPSTREAM_RETRY HTTP {status} attempt={attempt} "
                  f"delay_seconds={delay:.1f}", file=sys.stderr)
            time.sleep(delay)
            if metrics is not None:
                metrics.retries += 1
