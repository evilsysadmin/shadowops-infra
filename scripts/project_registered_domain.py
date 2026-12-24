#!/usr/bin/env python3
"""Attach only a registered staging hostname to its verified deny-all shell."""
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

import project_onboarding as onboarding
import project_pages_inventory as pages
import project_registered_holding as holding
import project_registered_holding_evidence as evidence
import project_registered_pages_provision as registered
from project_staging_protection import NoRedirect


class DomainBlocked(ValueError):
    pass


def zone_id(client):
    query = urllib.parse.urlencode({"name": pages.ZONE, "account.id": client.account})
    zones = client.get("/zones?" + query)
    matches = [z for z in zones if isinstance(z, dict) and z.get("name") == pages.ZONE] if isinstance(zones, list) else []
    if len(matches) != 1 or not isinstance(matches[0].get("id"), str) or not re.fullmatch(r"[a-fA-F0-9]{32}", matches[0]["id"]):
        raise DomainBlocked("Exact staging zone required")
    return matches[0]["id"]


class Writer:
    def __init__(self, account, token, read_token, *, project, root=onboarding.ROOT):
        if (not pages.ACCOUNT_PATTERN.fullmatch(account) or not token or not read_token or token == read_token):
            raise DomainBlocked("Independent domain mutation credential required")
        self.account, self.token = account, token
        self.project_name, self.hostname = registered._locked_target(project, root)

    def create(self, path, body, expected_host):
        domain_path = "/accounts/" + self.account + "/pages/projects/" + self.project_name + "/domains"
        alias_pattern = re.escape(self.project_name) + r"(?:-[a-z0-9]+)?\.pages\.dev\Z"
        domain_ok = path == domain_path and body == {"name": self.hostname}
        dns_ok = (isinstance(path, str) and re.fullmatch(r"/zones/[a-fA-F0-9]{32}/dns_records", path)
                  and isinstance(body, dict) and set(body) == {"type", "name", "content", "proxied", "ttl"}
                  and body.get("type") == "CNAME" and body.get("name") == self.hostname
                  and isinstance(body.get("content"), str) and re.fullmatch(alias_pattern, body["content"])
                  and body.get("proxied") is True and type(body.get("ttl")) is int and body["ttl"] == 1)
        if expected_host != self.hostname or not (domain_ok or dns_ok):
            raise DomainBlocked("Unapproved domain write")
        request = urllib.request.Request(pages.API + path, method="POST",
            data=json.dumps(body).encode(), headers={"Authorization": "Bearer " + self.token,
                "Accept": "application/json", "Content-Type": "application/json"})
        try:
            try:
                response = urllib.request.build_opener(NoRedirect()).open(request, timeout=20)
            except urllib.error.HTTPError:
                raise DomainBlocked("Domain write rejected") from None
            with response:
                raw = response.read(65537)
                if response.status not in (200, 201) or len(raw) > 65536:
                    raise DomainBlocked("Domain write outcome unverified")
            payload = json.loads(raw)
            if (not isinstance(payload, dict) or payload.get("success") is not True
                    or not isinstance(payload.get("result"), dict)
                    or payload["result"].get("name") != expected_host):
                raise DomainBlocked("Domain write identity unverified")
        except (OSError, urllib.error.URLError, ValueError):
            raise DomainBlocked("Domain write unavailable or outcome unknown") from None


def reconcile(project, holding_sha, request_id, *, client, writer, actions, root=onboarding.ROOT,
              verify=evidence.verify, check=holding.probe):
    name, host = registered._locked_target(project, root)
    if client.account != writer.account:
        raise DomainBlocked("Cloudflare account mismatch")
    verify(actions, project, holding_sha, request_id)
    state, snapshot = pages._inspect(client, project_name=name, hostname=host)
    current = tuple(state[k] for k in ("project", "domain", "dns"))
    if current not in (registered.EMPTY, registered.OWNED):
        raise DomainBlocked("Partial or foreign domain ownership")
    holding.postflight(project, holding_sha, client, root=root, check=check, allow_routing=True,
                       require_owned=current == registered.OWNED)
    if current == registered.OWNED:
        return {"project": project, "hostname": host, "status": "locked-domain-verified", "writes": 0}
    alias = snapshot.get("subdomain")
    zone = zone_id(client)
    # Recheck the exact absent state and the live holding perimeter immediately
    # before the only domain POST. An unknown write is never retried here.
    state, observed = pages._inspect(client, project_name=name, hostname=host)
    if tuple(state[k] for k in ("project", "domain", "dns")) != registered.EMPTY or observed.get("subdomain") != alias:
        raise DomainBlocked("Domain ownership changed before write")
    holding.postflight(project, holding_sha, client, root=root, check=check, allow_routing=True)
    path = "/accounts/" + client.account + "/pages/projects/" + name + "/domains"
    writer.create(path, {"name": host}, host)
    state, observed = pages._inspect(client, project_name=name, hostname=host)
    current = tuple(state[k] for k in ("project", "domain", "dns"))
    if current not in (("present", "present", "absent"), registered.OWNED) or observed.get("subdomain") != alias:
        raise DomainBlocked("Domain write not verified")
    writes = 1
    if current != registered.OWNED:
        holding.postflight(project, holding_sha, client, root=root, check=check, allow_routing=True)
        state, observed = pages._inspect(client, project_name=name, hostname=host)
        current = tuple(state[k] for k in ("project", "domain", "dns"))
        if observed.get("subdomain") != alias or zone_id(client) != zone:
            raise DomainBlocked("DNS ownership changed before write")
        if current == ("present", "present", "absent"):
            writer.create("/zones/" + zone + "/dns_records",
                          {"type": "CNAME", "name": host, "content": alias, "proxied": True, "ttl": 1}, host)
            writes += 1
        elif current != registered.OWNED:
            raise DomainBlocked("DNS ownership changed before write")
    return {"project": project, "hostname": host, "status": "domain-attached-pending-tls", "writes": writes}


def audit(project, holding_sha, *, client, root=onboarding.ROOT, check=holding.probe):
    name, host = registered._locked_target(project, root)
    state, _ = pages._inspect(client, project_name=name, hostname=host)
    if tuple(state[k] for k in ("project", "domain", "dns")) != registered.OWNED:
        raise DomainBlocked("Exact staging DNS and domain required")
    holding.postflight(project, holding_sha, client, root=root, check=check, allow_routing=True, require_owned=True)
    return {"project": project, "hostname": host, "status": "locked-https-verified", "game_ready": False}


def reconcile_locked(project, sha, run_id, *, env, client, writer, actions,
                     root=onboarding.ROOT, check=holding.probe):
    """The combined first attempt may use only its own verified prior jobs."""
    expected = {"GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REPOSITORY": "evilsysadmin/shadowops-infra",
                "GITHUB_REF": "refs/heads/main", "GITHUB_ACTOR": "evilsysadmin",
                "GITHUB_RUN_ATTEMPT": "1", "GITHUB_RUN_ID": str(run_id),
                "GITHUB_SHA": sha, "REGISTERED_LOCKED_MODE": "enabled",
                "REGISTERED_PAGES_APPLY_ENABLED": "enabled",
                "REGISTERED_PAGES_CONFIRM": registered.CONFIRM}
    item = onboarding.catalog(root).get(project)
    if (not item or item.get("staging_domain") != onboarding.LOCKED_DOMAIN
            or type(run_id) is not int or run_id <= 0
            or any(env.get(k) != v for k, v in expected.items())):
        raise DomainBlocked("Combined locked onboarding context required")
    def verify_current(reader, target, source, request):
        return evidence.verify_same_run(reader, target, source, request, run_id)
    return reconcile(project, sha, str(run_id), client=client, writer=writer,
                     actions=actions, root=root, verify=verify_current, check=check)


def main(argv, *, env=None):
    env = os.environ if env is None else env
    try:
        if len(argv) not in (3, 4) or argv[0] not in ("reconcile", "reconcile-locked", "audit"):
            raise DomainBlocked("Invalid domain operation")
        client = pages.CloudflareClient(env)
        if argv[0] == "reconcile" and len(argv) == 4:
            writer = Writer(client.account, env.get("PAGES_PROVISION_TOKEN", ""), env.get("CLOUDFLARE_API_TOKEN", ""), project=argv[1])
            result = reconcile(argv[1], argv[2], argv[3], client=client, writer=writer,
                               actions=evidence.Reader(env.get("GH_TOKEN", "")))
        elif argv[0] == "reconcile-locked" and len(argv) == 4:
            if not re.fullmatch(r"[1-9][0-9]{0,19}", argv[3]):
                raise DomainBlocked("Invalid locked run ID")
            writer = Writer(client.account, env.get("PAGES_PROVISION_TOKEN", ""),
                            env.get("CLOUDFLARE_API_TOKEN", ""), project=argv[1])
            result = reconcile_locked(argv[1], argv[2], int(argv[3]), env=env, client=client,
                                      writer=writer, actions=evidence.Reader(env.get("GH_TOKEN", "")))
        elif argv[0] == "audit" and len(argv) == 3:
            result = audit(argv[1], argv[2], client=client)
        else:
            raise DomainBlocked("Invalid domain operation")
        print("REGISTERED_DOMAIN_VERIFIED " + json.dumps(result, sort_keys=True))
        return 0
    except (ValueError, OSError, TypeError, KeyError):
        print("REGISTERED_DOMAIN_BLOCKED; inspect before retry", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
