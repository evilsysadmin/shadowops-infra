"""Conservative hostname admission for Universal SSL-backed Tunnel routes.

Pages/custom certificates have a different lifecycle and are not inferred from
hostname depth. Legacy exceptions are exact Chess route pairs, not wildcards.
"""
import re

ZONE = "shadowops.dpdns.org"
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
LEGACY_CHESS_ROUTES = {
    "api-staging.chess-studio.shadowops.dpdns.org": "http://127.0.0.1:4000",
    "api.chess-studio.shadowops.dpdns.org": "http://127.0.0.1:4100",
}


def require_flat_hostname(hostname):
    suffix = "." + ZONE
    if not isinstance(hostname, str) or not hostname.endswith(suffix):
        raise ValueError("Tunnel hostname must belong to ShadowOps zone")
    if not LABEL.fullmatch(hostname[:-len(suffix)]):
        raise ValueError("Tunnel hostname must be exactly one valid DNS label below zone")


def validate_tunnel_ingress(rules, *, allow_legacy_chess=False):
    """Reject new nested/foreign routes; allow only exact historical pairs."""
    if not isinstance(rules, list) or not rules:
        raise ValueError("Missing tunnel ingress")
    if not isinstance(rules[-1], dict) or rules[-1].get("hostname") is not None or rules[-1].get("service") != "http_status:404":
        raise ValueError("Tunnel must end in a deny-by-default fallback")
    seen = set()
    for rule in rules[:-1]:
        if not isinstance(rule, dict):
            raise ValueError("Malformed tunnel rule")
        host = rule.get("hostname")
        if not isinstance(host, str) or host in seen:
            raise ValueError("Missing or duplicate tunnel hostname")
        seen.add(host)
        if allow_legacy_chess and host in LEGACY_CHESS_ROUTES:
            if rule.get("service") != LEGACY_CHESS_ROUTES[host]:
                raise ValueError("Legacy tunnel route target changed")
        else:
            require_flat_hostname(host)
