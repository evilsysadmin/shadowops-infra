"""Read-only guest denial and login-entry observations for protected staging."""
import re
import urllib.error
import urllib.parse
import urllib.request

ISSUER = "https://id-staging.shadowops.dpdns.org"


class ProtectionError(ValueError):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def read_public(url, *, body=False):
    """No credentials, cookies, redirect following or unbounded body reads."""
    request = urllib.request.Request(url, method="GET", headers={
        "User-Agent": "ShadowOps-Staging-Observation/1.0", "Cache-Control": "no-cache"})
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=12) as response:
            raw = response.read(65537) if body else b""
            if len(raw) > 65536:
                raise ProtectionError("Login entry too large")
            return response.status, raw
    except urllib.error.HTTPError as exc:
        with exc:
            return exc.code, b""
    except OSError:
        raise ProtectionError("Public evidence unavailable") from None


def alias_hosts(project, project_name):
    if not isinstance(project_name, str) or not re.fullmatch(r"[a-z][a-z0-9-]*-staging", project_name):
        raise ProtectionError("Invalid Pages project identity")
    alias = project.get("subdomain")
    if not isinstance(alias, str) or not re.fullmatch(
            re.escape(project_name) + r"(?:-[a-z0-9]+)?\.pages\.dev", alias):
        raise ProtectionError("Invalid Pages alias")
    hosts = {alias}
    for key in ("canonical_deployment", "latest_deployment"):
        deployment = project.get(key)
        if key == "latest_deployment" and deployment is None:
            continue
        if not isinstance(deployment, dict) or not isinstance(deployment.get("url"), str):
            raise ProtectionError("Missing deployment alias")
        try:
            url = urllib.parse.urlsplit(deployment["url"])
            host = url.hostname
            valid = (url.scheme == "https" and host and url.netloc == host
                     and url.path in ("", "/") and not url.query and not url.fragment
                     and (host == alias or (host.endswith("." + alias)
                          and re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*", host))))
        except ValueError:
            valid = False
        if not valid:
            raise ProtectionError("Foreign deployment alias")
        hosts.add(host)
    return sorted(hosts)


def observe(project, *, project_name, hostname, audience, reader=read_public):
    """Inspect known provider snapshot and bounded public endpoints.

    This does not authenticate, attest a worker or verify a live release.
    """
    result = {"status": "blocked", "guest_denial": "not-verified",
              "login_entry": "not-verified", "authenticated_access": "not-verified",
              "deployment": "not-verified"}
    if (not isinstance(hostname, str)
            or not re.fullmatch(r"staging\.[a-z][a-z0-9-]*\.shadowops\.dpdns\.org", hostname)
            or not isinstance(audience, str) or not re.fullmatch(r"[a-z][a-z0-9-]*", audience)):
        return dict(result, reason="invalid-staging-identity")
    try:
        aliases = alias_hosts(project, project_name)
        configs = project.get("deployment_configs")
        for mode in ("production", "preview"):
            config = configs.get(mode) if isinstance(configs, dict) else None
            if (not isinstance(config, dict) or config.get("fail_open") is not False
                    or not isinstance(config.get("compatibility_flags"), list)
                    or "global_fetch_strictly_public" not in config["compatibility_flags"]):
                return dict(result, reason="provider-protection-policy-invalid")
        checks = [("https://" + host + path, 404) for host in aliases
                  for path in ("/", "/release.json")]
        checks += [("https://" + hostname + path, 401)
                   for path in ("/", "/release.json", "/assets/guest.js")]
        for url, expected in checks:
            status, _ = reader(url, body=False)
            if type(status) is not int or status != expected:
                return dict(result, reason="guest-denial-mismatch")
        result["guest_denial"] = "observed"
        status, raw = reader(ISSUER + "/login?" + urllib.parse.urlencode({"app": audience}), body=True)
        marker = ("https://" + hostname + "/?shadowops=central").encode()
        if (type(status) is not int or status != 200 or not isinstance(raw, bytes)
                or len(raw) > 65536 or marker not in raw):
            return dict(result, reason="login-entry-mismatch")
        return dict(result, status="observed", login_entry="observed")
    except (ProtectionError, OSError):
        return dict(result, reason="protection-evidence-unavailable")
