#!/usr/bin/env python3
"""Read-only, anonymous game surface audit. Not a live ShadowOps ID login test."""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
import ssl
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Game:
    slug: str
    environment: str
    hostname: str
    pages_project: str | None = None


# Explicit coverage of games not yet separately published.
UNPUBLISHED = ("tactics-of-matthias",)
GAMES = (
    Game("chess-studio", "staging", "staging.chess-studio.shadowops.dpdns.org"),
    Game("chess-studio", "production", "chess-studio.shadowops.dpdns.org"),
    Game("chronicles-of-matthias", "staging", "staging.chronicles.shadowops.dpdns.org", "chronicles-staging"),
    Game("chronicles-of-matthias", "production", "chronicles.shadowops.dpdns.org", "chronicles-production"),
    Game("star-adventures", "staging", "staging.staradvs.shadowops.dpdns.org", "staradvs-staging"),
    Game("football-of-matthias", "staging", "staging.football.shadowops.dpdns.org", "football-staging"),
    Game("snooker-of-matthias", "staging", "staging.snooker.shadowops.dpdns.org", "snooker-staging"),
    Game("pawn-action", "staging", "staging.pawnaction.shadowops.dpdns.org", "pawn-action-staging"),
    Game("tactical-shadowops", "staging", "staging.tactical.shadowops.dpdns.org", "tactical-staging"),
    Game("matthias-bridge-squad", "staging", "staging.bridgesquad.shadowops.dpdns.org", "bridgesquad-staging"),
    Game("matthias-bridge-squad", "production", "bridgesquad.shadowops.dpdns.org", "bridgesquad-production"),
    Game("ShadowOps-black-protocol", "staging", "staging.blackprotocol.shadowops.dpdns.org", "blackprotocol-staging"),
)
# Holding surfaces must still be tested; a 404 is not a playable release proof.
HOLDING = (Game("tactics-of-matthias", "staging", "staging.tactics.shadowops.dpdns.org", "tactics-staging"),)
ADDITIONAL = (
    Game("universe-portal", "staging", "staging.shadowops.dpdns.org", "shadowops-universe-staging"),
    Game("cka-simulator", "staging", "staging.cka.shadowops.dpdns.org"),
    Game("cyberradar", "staging", "staging.cyberradar.shadowops.dpdns.org"),
)
# Probe actual APIs (not SPA fallback routes) and known protected assets.
# No destructive endpoint or real account identifier is ever requested.
API_PROBES = (
    ("chess-studio", "staging", "api-staging.chess-studio.shadowops.dpdns.org", ("/api/games", "/api/profile", "/api/admin/users")),
    ("chess-studio", "production", "api.chess-studio.shadowops.dpdns.org", ("/api/games", "/api/profile", "/api/admin/users")),
    ("chronicles-of-matthias", "staging", "chronicles-api-staging.shadowops.dpdns.org", ("/api/chronicles/runs", "/api/chronicles/progression", "/api/chronicles/admin/users")),
    ("chronicles-of-matthias", "production", "chronicles-api.shadowops.dpdns.org", ("/api/chronicles/runs", "/api/chronicles/progression", "/api/chronicles/admin/users")),
    ("tactics-of-matthias", "staging", "staging.tactics.shadowops.dpdns.org", ("/api/tactics/runs",)),
)
ASSET_PROBES = (
    ("pawn-action", "staging", "staging.pawnaction.shadowops.dpdns.org", "/index.wasm"),
    ("ShadowOps-black-protocol", "staging", "staging.blackprotocol.shadowops.dpdns.org", "/index.wasm"),
)
IDENTITY_LIST = "https://id-staging.shadowops.dpdns.org/api/identity/admin/accounts"

ROUTES = ("/", "/index.html")
METHODS = ("GET", "HEAD")


@dataclass(frozen=True)
class Observation:
    game: str
    environment: str
    surface: str
    hostname: str
    path: str
    method: str
    status: int
    finding: str


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def endpoints():
    for game in GAMES + HOLDING + ADDITIONAL:
        yield game, "canonical", game.hostname
        # A project name is not an assigned hostname. Only the authenticated
        # Cloudflare inventory may resolve and probe its actual Pages aliases.


def classify(status: int, surface: str) -> str:
    if status in (200, 206):
        return "anonymous_content_review"
    if status in (401, 403):
        return "guest_denied"
    if status == 404:
        return "alias_denied" if surface == "pages-dev-main" else "not_found_unverified"
    if status == 503:
        return "fail_closed_unavailable"
    if 300 <= status < 400:
        return "redirect_unverified"
    if status == 0:
        return "network_unverified"
    return "unexpected_response"


def fetch_status(url: str, method: str) -> int:
    # Only fixed trusted hosts, no cookies, bearer tokens, redirects or TLS bypass.
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), NoRedirect())
    if method not in METHODS and (method != "POST" or url != IDENTITY_LIST):
        raise ValueError("unreviewed probe")
    request = urllib.request.Request(url, method=method, data=b'{"after":"","limit":1}' if method == "POST" else None, headers={
        "User-Agent": "ShadowOps-Identity-Guest-Exposure/1.0",
        "Accept": "text/html, application/json",
        "Cache-Control": "no-cache",
        **({"Content-Type":"application/json", "Origin":"https://id-staging.shadowops.dpdns.org"} if method=="POST" else {}),
    })
    try:
        with opener.open(request, timeout=8) as response:
            # Do not read response bodies, even on an accidental open API.
            return response.status
    except urllib.error.HTTPError as exc:
        exc.close()
        return exc.code
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0


def probes():
    for game, surface, host in endpoints():
        for path in ROUTES:
            for method in METHODS:
                yield game.slug, game.environment, surface, host, path, method
    for game, env, host, paths in API_PROBES:
        for path in paths:
            yield game, env, "private-api", host, path, "GET"
    for game, env, host, path in ASSET_PROBES:
        for method in METHODS:
            yield game, env, "protected-asset", host, path, method
    yield "shadowops-identity", "staging", "private-api", "id-staging.shadowops.dpdns.org", "/api/identity/admin/accounts", "POST"


def audit(request_status=fetch_status):
    def observe(probe):
        game, env, surface, host, path, method = probe
        status=request_status("https://"+host+path,method)
        return Observation(game,env,surface,host,path,method,status,classify(status,surface))
    # Modest bounded parallelism keeps a fleet outage inside the job timeout.
    with ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(observe,probes()))


def outcome(observations):
    findings = {o.finding for o in observations}
    if "anonymous_content_review" in findings:
        return "REVIEW_ANONYMOUS_200", 1
    if findings.intersection({"redirect_unverified", "unexpected_response"}):
        return "REVIEW_UNEXPECTED", 1
    if findings.intersection({"network_unverified", "not_found_unverified", "fail_closed_unavailable"}):
        return "NOT_FULLY_VERIFIED", 2
    return "GUEST_DENIAL_OBSERVED", 0


def main(argv):
    if argv != ["audit"]:
        print("Usage: game_identity_exposure.py audit", file=sys.stderr)
        return 64
    observations = audit()
    state, exit_code = outcome(observations)
    # Never log response bodies, server error text, authentication data or cookies.
    print(json.dumps({
        "state": state,
        "published_game_origins": len(GAMES),
        "unpublished_games": UNPUBLISHED,
        "additional_surfaces": [g.slug for g in ADDITIONAL],
        "pages_alias_inventory": "separate-provider-audit-required",
        "private_api_status": outcome([o for o in observations if o.surface == "private-api"])[0],
        "frontend_status": outcome([o for o in observations if o.surface in ("canonical", "protected-asset")])[0],
        "note": "HTTP status only; frontend and private API are classified separately. No live login, Identity freshness or Pages alias ownership verified; use the provider inventory.",
        "observations": [asdict(o) for o in observations],
    }, sort_keys=True))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
