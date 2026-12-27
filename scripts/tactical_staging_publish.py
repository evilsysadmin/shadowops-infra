#!/usr/bin/env python3
"""Tactical staging Pages handoff. Only trusted Infra manual workflow may call writes."""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import project_pages_inventory as pages_inventory
import tactical_pages_readiness as readiness
import tactical_source_admission as admission
from tactical_pages_provision import Client, ProvisionError

ISSUER = "https://id-staging.shadowops.dpdns.org"
HOST = readiness.HOST
ALIAS = "tactical-staging.pages.dev"
KEY = "SHADOWOPS_TACTICAL_SERVICE_CREDENTIAL"
# Optional: present only once the private save origin has been activated.
SAVE_KEY = "TACTICAL_SAVE_SERVICE_CREDENTIAL"
PROOF = re.compile(r"soc1_[A-Za-z0-9_-]{43}\Z")

class ReadinessBlocked(ProvisionError):
    """Fixed diagnostic categories only; no provider messages or secret values."""
    STAGES = frozenset({"identity-jwks-http-rejected", "identity-jwks-unavailable", "identity-jwks-invalid", "identity-login-not-active", "identity-http-rejected", "identity-response-too-large", "identity-endpoint-unavailable", "identity-audience-not-active", "identity-proof-not-provisioned", "incomplete-staging-ownership", "identity-binding-missing", "pages-project-missing", "pages-alias-invalid", "pages-policy-invalid", "pages-deployment-missing", "explicit-first-activation-required"})

    def __init__(self, stage, http_status=None):
        if stage not in self.STAGES:
            raise ValueError("Invalid readiness stage")
        if http_status is not None and (type(http_status) is not int or not 100 <= http_status <= 599):
            raise ValueError("Invalid readiness HTTP status")
        super().__init__("Tactical staging readiness blocked")
        self.stage = stage
        self.http_status = http_status


class BindingBlocked(ProvisionError):
    """A fixed, secret-free Pages binding failure stage."""
    STAGES = {
        "preflight-project", "preflight-production-vars", "preflight-preview-vars",
        "patch-rejected", "patch-http-400", "patch-http-401", "patch-http-403",
        "patch-http-404", "patch-http-409", "patch-http-422", "patch-http-429",
        "patch-http-500", "patch-http-502", "patch-http-503",
        "postpatch-policy", "postpatch-binding",
    }

    def __init__(self, stage, provider_code=None):
        if stage not in self.STAGES:
            raise ValueError("Invalid binding failure stage")
        if (provider_code is not None and
                (not isinstance(provider_code, str)
                 or not re.fullmatch(r"[1-9][0-9]{0,8}", provider_code))):
            raise ValueError("Invalid bounded provider code")
        super().__init__("Tactical Pages secret binding blocked")
        self.stage = stage
        self.provider_code = provider_code


class ReleaseAlignmentBlocked(ProvisionError):
    """Bounded, nonsecret canonical Pages production mismatch."""
    STAGES = frozenset({"canonical-missing", "canonical-invalid", "source-mismatch"})

    def __init__(self, stage, deployed_sha=None):
        if stage not in self.STAGES or (deployed_sha is not None and
                not re.fullmatch(r"[a-f0-9]{40}", deployed_sha)):
            raise ValueError("Invalid canonical deployment diagnostic")
        super().__init__("Canonical Pages release does not match admitted source")
        self.stage = stage
        self.deployed_sha = deployed_sha


class GuestDenialBlocked(ProvisionError):
    """Only public HTTP status and a fixed path category may leave CI."""
    STAGES = frozenset({
        "alias-root", "alias-release", "custom-root", "custom-asset", "custom-release"
    })

    def __init__(self, stage, observed):
        if stage not in self.STAGES or not re.fullmatch(r"[1-5][0-9]{2}|unavailable|invalid", observed):
            raise ValueError("Invalid guest-denial diagnostic")
        super().__init__("Guest-denial check blocked")
        self.stage = stage
        self.observed = observed


def project_path(client):
    return f"/accounts/{client.account}/pages/projects/{readiness.PROJECT}"

def require_private(client):
    status = readiness.inspect(client)
    if status["project"] != "present":
        raise ReadinessBlocked("pages-project-missing")
    project = client.get(project_path(client))
    if not isinstance(project, dict) or not readiness.ALIAS_PATTERN.fullmatch(
            str(project.get("subdomain", ""))):
        raise ReadinessBlocked("pages-alias-invalid")
    configs = project.get("deployment_configs") or {}
    for mode in ("production", "preview"):
        config = configs.get(mode) or {}
        if config.get("fail_open") is not False or "global_fetch_strictly_public" not in (
                config.get("compatibility_flags") or []):
            raise ReadinessBlocked("pages-policy-invalid")
    return project

def bound(vars_):
    """Identity secret always, the save secret at most, and nothing else."""
    return (isinstance(vars_, dict) and KEY in vars_ and not set(vars_) - {KEY, SAVE_KEY}
            and all(isinstance(value, dict) and value.get("type") == "secret_text"
                    for value in vars_.values()))


def require_existing_binding(project):
    """Existing-release operations must not silently repair a missing binding."""
    configs = project.get("deployment_configs") or {}
    production = (configs.get("production") or {}).get("env_vars") or {}
    preview = (configs.get("preview") or {}).get("env_vars") or {}
    if (not bound(production)
            or not isinstance(preview, dict) or preview):
        raise ReadinessBlocked("identity-binding-missing")
    return project


def issuer_ready(reader=None):
    url = ISSUER + "/login?app=tactical"
    if reader is None:
        def reader(address):
            req = urllib.request.Request(
                address, headers={"User-Agent": "ShadowOps-Tactical-Staging/1.0"})
            with urllib.request.urlopen(req, timeout=12) as response:
                if response.status != 200:
                    raise ReadinessBlocked("identity-login-not-active", response.status)
                raw = response.read(65537)
                if len(raw) > 65536:
                    raise ReadinessBlocked("identity-response-too-large")
                return raw
    try:
        raw = reader(url)
    except urllib.error.HTTPError as exc:
        status = exc.code if type(exc.code) is int and 100 <= exc.code <= 599 else None
        raise ReadinessBlocked("identity-http-rejected", status) from None
    except (OSError, urllib.error.URLError):
        raise ReadinessBlocked("identity-endpoint-unavailable") from None
    if not isinstance(raw, bytes) or (
        b"https://staging.tactical.shadowops.dpdns.org/?shadowops=central" not in raw
    ):
        raise ReadinessBlocked("identity-audience-not-active")

def issuer_keys_ready(reader=None):
    """Read-only check of the public verification dependency; no token or proof."""
    url = ISSUER + "/api/identity/jwks"
    if reader is None:
        def reader(address):
            req = urllib.request.Request(address, headers={
                "User-Agent": "ShadowOps-Tactical-Staging/1.0",
                "Accept": "application/json", "Cache-Control": "no-cache",
            })
            with urllib.request.build_opener(_NoRedirect()).open(req, timeout=12) as response:
                if response.status != 200:
                    raise ReadinessBlocked("identity-jwks-http-rejected", response.status)
                return response.read(32769)
    try:
        raw = reader(url)
    except urllib.error.HTTPError as exc:
        status = exc.code if type(exc.code) is int and 100 <= exc.code <= 599 else None
        raise ReadinessBlocked("identity-jwks-http-rejected", status) from None
    except (OSError, urllib.error.URLError):
        raise ReadinessBlocked("identity-jwks-unavailable") from None
    if not isinstance(raw, bytes) or len(raw) > 32768:
        raise ReadinessBlocked("identity-jwks-invalid")
    try:
        value = json.loads(raw)
        keys = value.get("keys") if isinstance(value, dict) else None
        if not isinstance(keys, list) or not 1 <= len(keys) <= 20:
            raise ValueError()
        if not any(isinstance(key, dict) and key.get("kty") == "OKP"
                   and key.get("crv") == "Ed25519" and key.get("use") == "sig"
                   and isinstance(key.get("kid"), str) and 0 < len(key["kid"]) <= 128
                   and isinstance(key.get("x"), str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", key["x"])
                   and "d" not in key for key in keys):
            raise ValueError()
    except (ValueError, UnicodeError, RecursionError):
        raise ReadinessBlocked("identity-jwks-invalid") from None

def identity_public_probe():
    started = time.monotonic()
    issuer_ready()
    issuer_keys_ready()
    elapsed_ms = max(0, round((time.monotonic() - started) * 1000))
    print("TACTICAL_IDENTITY_PUBLIC_READY login=ok jwks=ok elapsed_ms=" + str(elapsed_ms)
          + " authenticated_session=not-tested")

def current_proof():
    # Existing dedicated OCI Vault custody. Never print or export its full bundle.
    import oci
    from identity_staging_provision import read_consumer_proof
    proof = read_consumer_proof(oci, os.environ, "tactical")
    if not isinstance(proof, str) or not PROOF.fullmatch(proof):
        raise ReadinessBlocked("identity-proof-not-provisioned")
    return proof

def bind(client, proof):
    if not isinstance(proof, str) or not PROOF.fullmatch(proof):
        raise ProvisionError("Invalid independent Tactical service proof")
    try:
        project = require_private(client)
    except (readiness.InventoryError, ProvisionError):
        raise BindingBlocked("preflight-project") from None
    for mode in ("production", "preview"):
        vars_ = (project.get("deployment_configs") or {}).get(mode, {}).get("env_vars") or {}
        if not isinstance(vars_, dict) or set(vars_) - ({KEY, SAVE_KEY} if mode == "production" else set()):
            raise BindingBlocked("preflight-" + mode + "-vars")
    path = project_path(client)
    # The project already passed require_private() for production AND preview.
    # Cloudflare's PATCH supports partial deployment_config changes; do not
    # re-send unrelated compatibility flags or policy fields with a secret.
    # The post-patch require_private() below must prove both modes unchanged.
    try:
        client.write("PATCH", path, {"deployment_configs": {"production": {
            "env_vars": {KEY: {"type": "secret_text", "value": proof}},
        }}})
    except (readiness.InventoryError, ProvisionError) as exc:
        # Cloudflare's response body may contain private material. Only a
        # known numeric HTTP status from our own fixed Client error may pass.
        match = re.fullmatch(
            r"Cloudflare write rejected \(HTTP ([0-9]{3})\)(?: API ([1-9][0-9]{0,8}))?",
            str(exc))
        status = match.group(1) if match else None
        code = match.group(2) if match else None
        stage = "patch-http-" + status if status in {
            "400", "401", "403", "404", "409", "422", "429", "500", "502", "503"
        } else "patch-rejected"
        raise BindingBlocked(stage, code) from None
    try:
        updated = require_private(client)
    except (readiness.InventoryError, ProvisionError):
        raise BindingBlocked("postpatch-policy") from None
    vars_ = (updated.get("deployment_configs") or {}).get("production", {}).get("env_vars") or {}
    if not bound(vars_):
        raise BindingBlocked("postpatch-binding")
    return {"identity": "bound", "value_logged": "false"}

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Observe the *original* guest response, never a destination login page.

    urllib's default opener transparently follows 30x responses. That can
    disguise a failing 302 guest-denial policy as the 200 returned by Identity
    after following the redirect. It can also send the read-only audit to an
    unreviewed redirect origin. Keep every 30x as an observed HTTP status.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def probe(url):
    req = urllib.request.Request(url, headers={"User-Agent": "ShadowOps-Tactical-Smoke/1.0",
                                               "Cache-Control": "no-cache"})
    try:
        with urllib.request.build_opener(_NoRedirect()).open(req, timeout=15) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        # urllib raises HTTPError for 30x when redirects are disabled.
        return exc.code
    except urllib.error.URLError:
        raise ProvisionError("Tactical staging HTTPS unavailable") from None

def actual_alias_hosts(project):
    alias = project["subdomain"]
    hosts = {alias}
    found_deployment = False
    for field in ("latest_deployment", "canonical_deployment"):
        deployment = project.get(field)
        if deployment is None:
            continue
        if not isinstance(deployment, dict):
            raise ProvisionError("Invalid Pages deployment metadata")
        url = deployment.get("url")
        if not isinstance(url, str) or not url:
            continue
        parsed = urllib.parse.urlsplit(url)
        if (parsed.scheme != "https" or parsed.username or parsed.password or
                parsed.port is not None or parsed.path not in ("", "/") or
                parsed.query or parsed.fragment or
                not (parsed.hostname == alias or parsed.hostname.endswith("." + alias))):
            raise ProvisionError("Unexpected Pages deployment alias")
        hosts.add(parsed.hostname)
        found_deployment = True
    if not found_deployment:
        raise ReadinessBlocked("pages-deployment-missing")
    return sorted(hosts)


class DomainBlocked(ProvisionError):
    """Bounded stage/status/code diagnostics; never provider messages or secrets."""
    STAGES = frozenset({
        "preflight-project", "preflight-binding", "deployment-aliases",
        "alias-guest", "domain-read", "domain-create", "domain-response",
        "zone-read", "zone-ownership", "dns-read", "dns-ownership",
        "dns-create", "ownership-convergence",
    })

    def __init__(self, stage, *, observed=None, http_status=None, provider_code=None):
        if stage not in self.STAGES:
            raise ValueError("Invalid domain diagnostic")
        if observed is not None and not re.fullmatch(r"[1-5][0-9]{2}|unavailable|invalid", observed):
            raise ValueError("Invalid domain observation")
        if http_status is not None and not re.fullmatch(r"[1-5][0-9]{2}", http_status):
            raise ValueError("Invalid domain HTTP status")
        if provider_code is not None and not re.fullmatch(r"[1-9][0-9]{0,8}", provider_code):
            raise ValueError("Invalid domain provider code")
        super().__init__("Tactical domain blocked")
        self.stage, self.observed = stage, observed
        self.http_status, self.provider_code = http_status, provider_code


def domain_call(stage, operation, *args):
    try:
        return operation(*args)
    except (readiness.InventoryError, ProvisionError, OSError) as exc:
        match = re.fullmatch(
            r"Cloudflare (?:write rejected|GET failed) \(HTTP ([1-5][0-9]{2})\)(?: API ([1-9][0-9]{0,8}))?",
            str(exc))
        raise DomainBlocked(stage, http_status=match.group(1) if match else None,
                            provider_code=match.group(2) if match else None) from None


def domain_preflight(client, read_status, *, attempts=6, sleep=time.sleep):
    """Read-only propagation window. No domain/DNS mutation until all aliases deny."""
    if type(attempts) is not int or not 1 <= attempts <= 6:
        raise ValueError("Invalid domain preflight attempts")
    for attempt in range(attempts):
        project = domain_call("preflight-project", require_private, client)
        vars_ = (project.get("deployment_configs") or {}).get("production", {}).get("env_vars") or {}
        if not bound(vars_):
            raise DomainBlocked("preflight-binding")
        try:
            aliases = actual_alias_hosts(project)
        except ReadinessBlocked as exc:
            if exc.stage != "pages-deployment-missing" or attempt == attempts - 1:
                raise DomainBlocked("deployment-aliases") from None
            sleep(5)
            continue
        except (ProvisionError, ValueError):
            raise DomainBlocked("deployment-aliases") from None
        pending = None
        for hostname in aliases:
            for suffix in ("/", "/release.json"):
                try:
                    status = read_status("https://" + hostname + suffix)
                except (ProvisionError, readiness.InventoryError, OSError):
                    status = None
                if status == 404:
                    continue
                observed = ("unavailable" if status is None else
                            str(status) if type(status) is int and 100 <= status <= 599 else "invalid")
                # A successful or redirected guest response is never treated as propagation.
                if status not in (None, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524, 525, 526):
                    raise DomainBlocked("alias-guest", observed=observed)
                pending = observed
        if pending is None:
            return project
        if attempt == attempts - 1:
            raise DomainBlocked("alias-guest", observed=pending)
        sleep(5)


def attach_domain(client, read_status=probe, *, attempts=6, sleep=time.sleep):
    project = domain_preflight(client, read_status, attempts=attempts, sleep=sleep)
    alias = project["subdomain"]
    project_url = project_path(client)
    domain_path = project_url + "/domains/" + urllib.parse.quote(HOST, safe="")
    if domain_call("domain-read", client.get, domain_path) is None:
        result = domain_call("domain-create", client.write, "POST", project_url + "/domains", {"name": HOST})
        if not isinstance(result, dict) or result.get("name") != HOST:
            raise DomainBlocked("domain-response")
    zones = domain_call("zone-read", client.get, "/zones?" + urllib.parse.urlencode(
        {"name": readiness.ZONE, "account.id": client.account}))
    matches = [x for x in zones or [] if isinstance(x, dict) and x.get("name") == readiness.ZONE]
    if len(matches) != 1 or not isinstance(matches[0].get("id"), str):
        raise DomainBlocked("zone-ownership")
    dns_base = "/zones/" + urllib.parse.quote(matches[0]["id"], safe="") + "/dns_records"
    query = urllib.parse.urlencode({"name": HOST, "per_page": 100})
    existing = domain_call("dns-read", client.get, dns_base + "?" + query)
    if not isinstance(existing, list) or len(existing) > 1:
        raise DomainBlocked("dns-ownership")
    if existing:
        row = existing[0]
        if (not isinstance(row, dict) or row.get("name") != HOST or row.get("type") != "CNAME" or
                row.get("proxied") is not True or
                str(row.get("content", "")).rstrip(".") != alias):
            raise DomainBlocked("dns-ownership")
    else:
        domain_call("dns-create", client.write, "POST", dns_base,
                    {"type": "CNAME", "name": HOST, "content": alias, "proxied": True, "ttl": 1})
    for attempt in range(attempts):
        verified = domain_call("ownership-convergence", readiness.inspect, client)
        if verified["domain"] == "present" and verified["dns"] == "present":
            return {"domain": "owned", "dns": "owned", "alias_guest": "denied"}
        if attempt < attempts - 1:
            sleep(5)
    raise DomainBlocked("ownership-convergence")


def audit_canonical_release(client, expected_sha):
    """Check real Pages production deployment SHA, never latest preview.

    Cloudflare's canonical_deployment is documented as the most recent
    production deployment. Unlike latest_deployment, it cannot point to a
    preview build that happens to have been uploaded more recently.
    """
    if not isinstance(expected_sha, str) or not admission.SHA.fullmatch(expected_sha):
        raise ReleaseAlignmentBlocked("canonical-invalid")
    project = require_private(client)
    deployment = project.get("canonical_deployment")
    if deployment is None:
        raise ReleaseAlignmentBlocked("canonical-missing")
    if not isinstance(deployment, dict):
        raise ReleaseAlignmentBlocked("canonical-invalid")
    try:
        deployed = pages_inventory.canonical_source_sha(deployment)
    except pages_inventory.InventoryError:
        raise ReleaseAlignmentBlocked("canonical-invalid") from None
    if deployed != expected_sha:
        raise ReleaseAlignmentBlocked("source-mismatch", deployed)
    return deployed


def plan_automatic_release(client, source_sha, *, read_status=probe, check_issuer=issuer_ready,
                           existing_only=False):
    """Read-only green-source reconciliation; no implicit repairs.

    Only explicit activation/reconcile may create a wholly absent staging
    project with a live Identity audience. Routine release signals and
    scheduled reconciliation require an existing owned deployment.
    """
    if not isinstance(source_sha, str) or not admission.SHA.fullmatch(source_sha):
        raise ReleaseAlignmentBlocked("canonical-invalid")
    inventory = readiness.inspect(client)
    if all(inventory[k] == "absent" for k in ("project", "domain", "dns")):
        if existing_only:
            raise ReadinessBlocked("explicit-first-activation-required")
        # First publication is authorized by the protected staging environment;
        # no adoption or mutation of a foreign existing resource is allowed.
        check_issuer()
        return {"publish": True, "reason": "first-activation"}
    if inventory["domain"] != "present" or inventory["dns"] != "present":
        raise ReadinessBlocked("incomplete-staging-ownership")
    project = require_existing_binding(require_private(client))
    # Check the existing guest denial and Identity callback *before* any cloud
    # mutation. A broken login or guest policy must not be overwritten blindly.
    check_issuer()
    smoke_guest(read_status, aliases=actual_alias_hosts(project))
    try:
        audit_canonical_release(client, source_sha)
    except ReleaseAlignmentBlocked as exc:
        if exc.stage != "source-mismatch":
            raise
        return {"publish": True, "reason": "source-mismatch"}
    return {"publish": False, "reason": "current"}


def verify_published_canonical(client, expected_sha, *, attempts=6, sleep=time.sleep):
    """Read-after-write Pages convergence gate for a manually approved release.

    A production upload may take a few seconds to appear as canonical.
    Retry only bounded metadata mismatches; foreign ownership, failed private
    policy or Cloudflare API faults fail immediately. Never make cloud writes.
    """
    if not isinstance(expected_sha, str) or not admission.SHA.fullmatch(expected_sha):
        raise ReleaseAlignmentBlocked("canonical-invalid")
    if type(attempts) is not int or not 1 <= attempts <= 6:
        raise ValueError("Invalid bounded release verification attempts")
    for index in range(attempts):
        try:
            return audit_canonical_release(client, expected_sha)
        except ReleaseAlignmentBlocked:
            if index == attempts - 1:
                raise
            sleep(3)


def smoke_guest(read_status=probe, aliases=None):
    if not aliases:
        raise ProvisionError("Explicit real Pages alias inventory required")
    checks = [(f"https://{alias}/", 404, "alias-root") for alias in aliases]
    checks += [(f"https://{alias}/release.json", 404, "alias-release") for alias in aliases]
    checks += [
        ("https://" + HOST + "/", 401, "custom-root"),
        ("https://" + HOST + "/assets/guest.js", 401, "custom-asset"),
        ("https://" + HOST + "/release.json", 401, "custom-release"),
    ]
    for address, expected, stage in checks:
        try:
            observed = read_status(address)
        except (ProvisionError, readiness.InventoryError, OSError):
            raise GuestDenialBlocked(stage, "unavailable") from None
        if observed != expected:
            code = str(observed) if type(observed) is int and 100 <= observed <= 599 else "invalid"
            raise GuestDenialBlocked(stage, code)
    return {"guest": "denied", "pages_alias": "denied", "identity_login": "required"}

def main():
    try:
        if sys.argv[1:] == ["identity-ready"]:
            current_proof()
            identity_public_probe()
            print("TACTICAL_IDENTITY_READY audience=tactical proof_logged=false")
        elif sys.argv[1:] == ["identity-probe"]:
            identity_public_probe()
        elif sys.argv[1:] == ["existing-ready"]:
            client = Client(os.environ)
            inventory = readiness.inspect(client)
            if inventory["domain"] != "present" or inventory["dns"] != "present":
                raise ReadinessBlocked("incomplete-staging-ownership")
            project = require_existing_binding(require_private(client))
            identity_public_probe()
            smoke_guest(aliases=actual_alias_hosts(project))
            print("TACTICAL_EXISTING_RELEASE_READY bindings=verified guest=denied")
        elif sys.argv[1:] == ["bind"]:
            issuer_ready()
            bind(Client(os.environ), current_proof())
            print("TACTICAL_PAGES_SECRET_BOUND proof_logged=false")
        elif sys.argv[1:] == ["domain"]:
            attach_domain(Client(os.environ))
            print("TACTICAL_PAGES_DOMAIN_BOUND alias_guest=denied")
        elif (len(sys.argv) in (3, 4) and sys.argv[1] == "auto-plan"
              and (len(sys.argv) == 3 or sys.argv[3] == "--existing-only")):
            # Read-only planning; exact artifact admission follows before writes.
            source_sha = sys.argv[2]
            if len(sys.argv) == 4:
                decision = plan_automatic_release(Client(os.environ), source_sha, existing_only=True)
            else:
                decision = plan_automatic_release(Client(os.environ), source_sha)
            output = os.environ.get("GITHUB_OUTPUT")
            if not output:
                raise ProvisionError("Automatic release plan requires Actions output")
            with open(output, "a", encoding="utf-8") as stream:
                stream.write("publish=" + str(decision["publish"]).lower() + "\n")
                stream.write("reason=" + decision["reason"] + "\n")
            print("TACTICAL_STAGING_AUTO_PLAN status=" + decision["reason"]
                  + " publish=" + str(decision["publish"]).lower()
                  + " source=" + source_sha[:12])
            if decision == {"publish": False, "reason": "current"}:
                # The read-only plan checked Identity, guest denial and exact
                # canonical SHA. This does not attest a new upload or a login.
                print("TACTICAL_STAGING_CURRENT_SHA_VERIFIED source=" + source_sha
                      + " deployed=" + source_sha + " guest=denied authenticated=not-tested")
        elif len(sys.argv) == 3 and sys.argv[1] == "release-verify":
            # Last release gate after Wrangler and guest-denial checks. Never
            # trust a successful upload without exact canonical SHA parity.
            source_sha = sys.argv[2]
            deployed = verify_published_canonical(Client(os.environ), source_sha)
            print("TACTICAL_STAGING_PUBLISHED_SHA_VERIFIED source="
                  + source_sha[:12] + " deployed=" + deployed[:12]
                  + " guest_auth=separately-gated")
        elif sys.argv[1:] == ["release-audit"]:
            # Read-only source GET and Cloudflare project GET. The bounded SHA
            # receipt must NEVER be mistaken for guest or signed-in acceptance.
            source_sha = admission.current_sha(
                admission.GithubReader(os.environ.get("GH_TOKEN", "")))
            deployed = audit_canonical_release(Client(os.environ), source_sha)
            print("TACTICAL_STAGING_RELEASE_ALIGNMENT status=current"
                  " source=" + source_sha[:12] + " deployed=" + deployed[:12]
                  + " guest_auth=not-verified")
        elif sys.argv[1:] in (["smoke-guest"], ["smoke-audit"]):
            client = Client(os.environ)
            if sys.argv[1:] == ["smoke-audit"]:
                # Unlike publication, this is read-only. No published domain
                # yet is a clean pre-release state; partial routing must fail.
                inventory = readiness.inspect(client)
                if inventory["domain"] == "absent" and inventory["dns"] == "absent":
                    require_private(client)
                    print("TACTICAL_STAGING_GUEST_AUDIT status=not-cut-over")
                    return 0
                if inventory["domain"] != "present" or inventory["dns"] != "present":
                    raise ProvisionError("Incomplete Tactical domain routing")
            project = require_private(client)
            smoke_guest(aliases=actual_alias_hosts(project))
            print("TACTICAL_STAGING_GUEST_DENIAL_VERIFIED")
        else:
            raise ProvisionError("Usage: identity-ready | identity-probe | existing-ready | bind | domain | smoke-guest | smoke-audit | release-audit | release-verify SHA | auto-plan SHA [--existing-only]")
        return 0
    except ReleaseAlignmentBlocked as exc:
        marker = ("TACTICAL_STAGING_RELEASE_ALIGNMENT status=blocked"
                  " stage=" + exc.stage)
        if exc.deployed_sha:
            marker += " deployed=" + exc.deployed_sha[:12]
        print(marker, file=sys.stderr)
        return 1
    except GuestDenialBlocked as exc:
        print("TACTICAL_STAGING_BLOCKED type=ProvisionError stage=guest-" + exc.stage
              + " observed=" + exc.observed, file=sys.stderr)
        return 1
    except ReadinessBlocked as exc:
        marker = "TACTICAL_STAGING_BLOCKED type=ProvisionError stage=" + exc.stage
        if exc.http_status is not None:
            marker += " http_status=" + str(exc.http_status)
        print(marker, file=sys.stderr)
        return 1
    except DomainBlocked as exc:
        marker = "TACTICAL_STAGING_BLOCKED type=ProvisionError stage=domain-" + exc.stage
        for key in ("observed", "http_status", "provider_code"):
            value = getattr(exc, key)
            if value is not None:
                marker += " " + key + "=" + value
        print(marker, file=sys.stderr)
        return 1
    except BindingBlocked as exc:
        # Only a finite categorical stage may leave the protected runner.
        marker = "TACTICAL_STAGING_BLOCKED type=ProvisionError stage=" + exc.stage
        if exc.provider_code is not None:
            marker += " provider_code=" + exc.provider_code
        print(marker, file=sys.stderr)
        return 1
    except Exception as exc:
        # OCI exceptions can contain secret identifiers; never display their message.
        print("TACTICAL_STAGING_BLOCKED type=" + type(exc).__name__, file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
