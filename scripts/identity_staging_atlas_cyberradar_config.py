"""Pure, staging-only Radar configuration derivation. No I/O or activation."""
import base64
from copy import deepcopy
import re

from identity_staging_atlas import _connection, AtlasConfigurationError

AUDIENCE = "cyberradar"
DATABASE_FIELDS = frozenset({
    "mongo_uri", "admin_inventory_mongo_uri", "mongo_ca_pem", "mongo_privilege_mode",
})
KNOWN = frozenset({"chess-studio", "chronicles", "cka-simulator", "football",
                   "pawn-action", "snooker", "staradvs", "bridgesquad", AUDIENCE})
PROOF = re.compile(r"soc1_[A-Za-z0-9_-]{43}\Z")


class RadarConfigBlocked(ValueError):
    pass


def _consumers(config):
    values = config.get("consumers")
    if (not isinstance(values, dict) or "chronicles" not in values
            or not set(values) <= KNOWN
            or any(not isinstance(v, str) or not PROOF.fullmatch(v) for v in values.values())
            or len(set(values.values())) != len(values)):
        raise RadarConfigBlocked("Invalid independent consumer credentials")
    return values


def candidate_config(active, vault_service):
    """Return exact active Atlas configuration plus one independently held proof."""
    if any(not isinstance(x, dict) or x.get("environment") != "staging"
           for x in (active, vault_service)):
        raise RadarConfigBlocked("Staging custody required")
    old, new = _consumers(active), _consumers(vault_service)
    if AUDIENCE in old or set(new) != set(old) | {AUDIENCE} or any(
            new[k] != v for k, v in old.items()):
        raise RadarConfigBlocked("Vault is not an exact single-consumer extension")
    proof = new[AUDIENCE][5:]
    if (base64.urlsafe_b64encode(base64.urlsafe_b64decode(proof + "=")).decode().rstrip("=") != proof
            or proof == active.get("signing_seed")):
        raise RadarConfigBlocked("Independent canonical Radar proof required")
    ignored = DATABASE_FIELDS | {"consumers"}
    if ({k: v for k, v in active.items() if k not in ignored}
            != {k: v for k, v in vault_service.items() if k not in ignored}):
        raise RadarConfigBlocked("Non-database custody changed")
    if active.get("mongo_ca_pem") != "" or active.get("mongo_privilege_mode") != "database-scoped":
        raise RadarConfigBlocked("Database-scoped Atlas custody required")
    try:
        app_host, app_user = _connection(active.get("mongo_uri"))
        inv_host, inv_user = _connection(active.get("admin_inventory_mongo_uri"))
    except AtlasConfigurationError:
        raise RadarConfigBlocked("Invalid Atlas connection custody") from None
    if app_host != inv_host or app_user == inv_user:
        raise RadarConfigBlocked("Independent same-cluster Atlas users required")
    result = deepcopy(active)
    result["consumers"][AUDIENCE] = new[AUDIENCE]
    return result
