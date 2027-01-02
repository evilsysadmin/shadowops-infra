#!/usr/bin/env python3
"""Read-only Cloudflare Pages *historic* alias exposure for ShadowOps games.

Existing game-identity-exposure.py checks canonical FQDNs. This companion
enumerates actual main and immutable/preview aliases from owned Cloudflare
project metadata, then tests anonymous HTTPS access with no cookies or redirects.
It never deletes assets, updates DNS, changes deployments or treats denial
as proof that an authenticated game works.
"""
from __future__ import annotations

import concurrent.futures
from dataclasses import dataclass
import json
import ssl
import urllib.error
import urllib.request
import os
import re
import sys
import urllib.parse

import game_identity_exposure as exposure
from staradvs_pages import AdmissionError, CloudflareClient

PAGE_SIZE = 25  # Cloudflare Pages deployment endpoint maximum
MAX_PAGES = 10
MAX_HOSTS_PER_PROJECT = 100
PATHS = ("/", "/release.json")
WORKERS = 12
ALLOWED_DENIAL = {401, 403, 404}


class InventoryError(Exception):
    pass


@dataclass(frozen=True)
class GuestProbe:
    status: int
    access_login: bool = False


def is_access_login_redirect(origin_url: str, status: int, location: object) -> bool:
    """Recognize only an exact HTTPS Cloudflare Access login challenge target.

    The returned boolean is *observational*, not cryptographic proof of
    Cloudflare Access enforcement. A response origin can fabricate a redirect.
    Neither the Location nor the team hostname is printed or persisted.
    """
    if status not in (302, 303, 307) or not isinstance(location, str):
        return False
    if not location or len(location) > 2048:
        return False
    try:
        src = urllib.parse.urlsplit(origin_url)
        dst = urllib.parse.urlsplit(location)
        if (src.scheme != "https" or not src.hostname or not src.hostname.endswith(".pages.dev")
                or src.username or src.password or src.port is not None
                or dst.scheme != "https" or not dst.hostname or dst.username or dst.password
                or dst.port is not None or dst.fragment
                or not re.fullmatch(r"[a-z0-9-]{1,63}\.cloudflareaccess\.com", dst.hostname)
                or dst.path != "/cdn-cgi/access/login/" + src.hostname):
            return False
    except ValueError:
        return False
    return True


def fetch_pages_guest(url: str, method: str) -> GuestProbe:
    # No cookie, token, redirect follow, response body logging or TLS bypass.
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        exposure.NoRedirect())
    req = urllib.request.Request(url, method=method, headers={
        "User-Agent": "ShadowOps-Pages-Historic-Guest/1.0",
        "Accept": "text/html,application/json",
        "Cache-Control": "no-cache",
    })
    try:
        with opener.open(req, timeout=8) as response:
            return GuestProbe(response.status)
    except urllib.error.HTTPError as exc:
        try:
            return GuestProbe(exc.code, is_access_login_redirect(
                url, exc.code, exc.headers.get("Location") if exc.headers else None
            ))
        finally:
            exc.close()
    except (urllib.error.URLError, OSError, TimeoutError):
        return GuestProbe(0)


def projects():
    return [g for g in exposure.GAMES + exposure.HOLDING + exposure.ADDITIONAL
            if g.pages_project is not None]


def main_alias(project: str, hostname: object) -> str:
    if not isinstance(project, str) or not re.fullmatch(r"[a-z0-9-]{3,64}", project):
        raise InventoryError("Pages project not allowlisted")
    if (not isinstance(hostname, str) or
            not re.fullmatch(re.escape(project) + r"(?:-[a-z0-9]+)?\.pages\.dev", hostname)):
        raise InventoryError("Unexpected Pages alias")
    return hostname


def deployment_host(url: object, alias: str) -> str:
    if not isinstance(url, str) or len(url) > 512:
        raise InventoryError("Missing/unsafe Pages deployment URL")
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        raise InventoryError("Invalid Pages URL") from None
    if (parsed.scheme != "https" or parsed.username or parsed.password or
            port is not None or parsed.path not in ("", "/") or
            parsed.query or parsed.fragment or not parsed.hostname):
        raise InventoryError("Unexpected Pages deployment URL")
    host = parsed.hostname
    if host == alias:
        return host
    if not host.endswith("." + alias):
        raise InventoryError("Foreign Pages deployment hostname")
    prefix = host[:-(len(alias) + 1)]
    if not re.fullmatch(r"[a-z0-9-]{1,63}", prefix):
        raise InventoryError("Unsafe Pages deployment subdomain")
    return host


def list_hosts(client, game) -> tuple[list[str], bool]:
    project = game.pages_project
    path = f"/accounts/{client.account}/pages/projects/{project}"
    status, obj = client.request("GET", path)
    if status == 404:
        raise InventoryError("Pages project not deployed")
    if status != 200 or not isinstance(obj, dict):
        raise InventoryError("Unreadable Pages project")
    if (obj.get("name") != project or obj.get("production_branch") != "main" or
            obj.get("source")):
        raise InventoryError("Foreign Pages source/project")
    alias = main_alias(project, obj.get("subdomain"))
    domains = obj.get("domains") or []
    if (not isinstance(domains, list) or
            any(not isinstance(name, str) or name not in {game.hostname, alias}
                for name in domains)):
        raise InventoryError("Unexpected Pages custom domains")
    hosts = [alias]
    for name in ("latest_deployment", "canonical_deployment"):
        row = obj.get(name)
        if row is not None:
            if not isinstance(row, dict):
                raise InventoryError("Malformed Pages deployment metadata")
            candidate = deployment_host(row.get("url"), alias)
            if candidate not in hosts:
                hosts.append(candidate)

    # Pages deployments allow at most 25 per page. Preserve result_info
    # instead of guessing that a short result list is the entire history.
    def page(number):
        status, rows, info = client.request_with_info(
            path + "/deployments?" + urllib.parse.urlencode(
                {"page": number, "per_page": PAGE_SIZE}))
        if status != 200 or not isinstance(rows, list) or len(rows) > PAGE_SIZE:
            raise InventoryError("Unreadable Pages deployment history")
        return rows, info

    def metadata(rows, info, number):
        if not isinstance(info, dict):
            return None
        values = [info.get(k) for k in ("page", "per_page", "count", "total_count", "total_pages")]
        if any(type(n) is not int or n < 0 for n in values):
            return None
        actual, size, count, total, pages = values
        # Some zero-row providers represent the empty inventory with one page.
        expected = (total + PAGE_SIZE - 1) // PAGE_SIZE
        if (actual != number or size != PAGE_SIZE or count != len(rows)
                or pages != expected and not (total == 0 and pages == 1)
                or count != min(PAGE_SIZE, max(0, total - (number - 1) * PAGE_SIZE))):
            return None
        return total, pages

    def owned_rows(rows):
        ids = []
        for row in rows:
            if not isinstance(row, dict) or row.get("project_name") not in (None, project):
                raise InventoryError("Foreign Pages history record")
            candidate = deployment_host(row.get("url"), alias)
            if candidate not in hosts:
                hosts.append(candidate)
            # Additional branch aliases are owned only if the provider returns
            # them for the same project and their exact suffix is valid.
            extra = row.get("aliases") or []
            if not isinstance(extra, list) or len(extra) > 100:
                raise InventoryError("Malformed Pages alias inventory")
            for url in extra:
                if url == "https://" + game.hostname or url == "https://" + game.hostname + "/":
                    continue  # canonical origin is checked separately
                candidate = deployment_host(url, alias)
                if candidate not in hosts:
                    hosts.append(candidate)
            ident = row.get("id")
            ids.append(ident if isinstance(ident, str) and 0 < len(ident) <= 128 else None)
        return ids

    rows, info = page(1)
    first_ids = owned_rows(rows)
    first_aliases = tuple((row.get("url"), tuple(row.get("aliases") or [])) for row in rows)
    expected = metadata(rows, info, 1)
    if expected is None or None in first_ids or len(set(first_ids)) != len(first_ids):
        return hosts, False
    total, pages = expected
    seen = set(first_ids)
    for number in range(2, min(pages, MAX_PAGES) + 1):
        try:
            rows, info = page(number)
        except (AdmissionError, InventoryError, OSError):
            return hosts, False
        ids = owned_rows(rows)
        if (metadata(rows, info, number) != expected or None in ids
                or len(set(ids)) != len(ids) or seen.intersection(ids)):
            return hosts, False
        seen.update(ids)
    if pages > MAX_PAGES or len(seen) != total:
        return hosts, False

    # Page-number pagination is not an immutable snapshot. A final first-page
    # fence detects new deployments or retention pruning during the walk.
    try:
        rows, info = page(1)
    except (AdmissionError, InventoryError, OSError):
        return hosts, False
    if metadata(rows, info, 1) != expected or owned_rows(rows) != first_ids:
        return hosts, False
    return hosts, tuple((row.get("url"), tuple(row.get("aliases") or [])) for row in rows) == first_aliases



def assess_one(client, game, request_status) -> dict:
    result = {
        "game": game.slug,
        "environment": game.environment,
        "project": game.pages_project,
        "state": "NOT_FULLY_VERIFIED",
        "hosts_discovered": 0,
        "hosts_probed": 0,
        "historic_inventory_complete": False,
        "skipped_hosts": 0,
        "exposed_host_count": 0,
        "access_login_challenge_count": 0,
        "unverified_host_count": 0,
    }
    try:
        hosts, completed = list_hosts(client, game)
    except InventoryError as exc:
        # This exception is generated only by our fixed, sanitized stage labels.
        result["reason"] = str(exc)
        return result
    except AdmissionError as exc:
        # The shared Cloudflare client returns a fixed HTTP-status-only string
        # on GET failures. Never print arbitrary SDK/provider response content.
        match = re.fullmatch(r"Cloudflare GET failed \(HTTP ([45][0-9]{2})\)", str(exc))
        result["reason"] = "provider-http-" + match.group(1) if match else "provider_request_unavailable"
        return result
    except Exception:
        # Never log Cloudflare SDK/HTTP exception content or secret values.
        result["reason"] = "provider_request_unavailable"
        return result
    result["hosts_discovered"] = len(hosts)
    result["historic_inventory_complete"] = completed
    selected = hosts[:MAX_HOSTS_PER_PROJECT]
    result["hosts_probed"] = len(selected)
    result["skipped_hosts"] = len(hosts) - len(selected)

    def observe(pair):
        host, path = pair
        try:
            observation = request_status("https://" + host + path, "GET")
        except Exception:
            observation = GuestProbe(0)
        if isinstance(observation, GuestProbe):
            status = observation.status
            access_login = observation.access_login
        else:
            status, access_login = observation, False
        if type(status) is not int or type(access_login) is not bool:
            status, access_login = 0, False
        return host, path, status, access_login

    targets = [(host, path) for host in selected for path in PATHS]
    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
        observations = list(pool.map(observe, targets))
    grouped = {host: [] for host in selected}
    for host, path, status, access_login in observations:
        grouped[host].append((status, access_login))
    # The repository and its Actions logs are PUBLIC. Publishing even a
    # bounded set of opaque 8-hex legacy deployment hostnames gives attackers
    # an index of direct-access bypasses. Emit counts ONLY, never hostnames.
    result["exposed_host_count"] = sum(
        any(code in (200, 206) for code, _ in codes) for codes in grouped.values()
    )
    # Distinguish a strict Access login redirect from a generic 302 without
    # treating either as proof of revocation, authorized access or full
    # historic coverage. A challenge redirect is not an authenticated E2E.
    result["access_login_challenge_count"] = sum(
        any(access and code in (302, 303, 307) for code, access in codes)
        and all(code in ALLOWED_DENIAL or (access and code in (302, 303, 307))
                for code, access in codes)
        for codes in grouped.values()
    )
    result["unverified_host_count"] = sum(
        any(code not in ALLOWED_DENIAL | {200, 206}
            and not (access and code in (302, 303, 307))
            for code, access in codes)
        for codes in grouped.values()
    )
    if result["exposed_host_count"]:
        result["state"] = "REVIEW_ANONYMOUS_200"
    elif (not completed or result["skipped_hosts"] or result["unverified_host_count"]
          or result["access_login_challenge_count"]):
        result["state"] = "NOT_FULLY_VERIFIED"
    else:
        result["state"] = "GUEST_DENIAL_OBSERVED"
    return result


def audit(client, request_status=fetch_pages_guest) -> dict:
    results = [assess_one(client, game, request_status) for game in projects()]
    states = {x["state"] for x in results}
    state = ("REVIEW_ANONYMOUS_200" if "REVIEW_ANONYMOUS_200" in states else
             "NOT_FULLY_VERIFIED" if "NOT_FULLY_VERIFIED" in states else
             "GUEST_DENIAL_OBSERVED")
    return {
        "state": state,
        "pages_projects": len(results),
        "note": "Read-only historical alias probe; NOT a signed-in Identity test",
        "projects": results,
    }


def main(argv):
    if argv != ["audit"]:
        print("Usage: game_identity_pages_history.py audit", file=sys.stderr)
        return 64
    try:
        report = audit(CloudflareClient(os.environ))
    except Exception:
        print("GAME_IDENTITY_PAGES_HISTORY_UNAVAILABLE (provider or runtime)",
              file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return {"REVIEW_ANONYMOUS_200": 1, "NOT_FULLY_VERIFIED": 2,
            "GUEST_DENIAL_OBSERVED": 0}[report["state"]]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
