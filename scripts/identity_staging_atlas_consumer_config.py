"""Shared single-audience staging candidate derivation; pure, no host authority."""
import base64
from copy import deepcopy
import re

from identity_staging_atlas import _connection, AtlasConfigurationError

DATABASE_FIELDS = frozenset({
    "mongo_uri", "admin_inventory_mongo_uri", "mongo_ca_pem", "mongo_privilege_mode",
})
PROOF = re.compile(r"soc1_[A-Za-z0-9_-]{43}\Z")


class ConsumerConfigBlocked(ValueError):
    pass


def _consumers(config, known):
    values = config.get("consumers")
    if (not isinstance(values, dict) or "chronicles" not in values
            or not set(values) <= known
            or any(not isinstance(v, str) or not PROOF.fullmatch(v) for v in values.values())
            or len(set(values.values())) != len(values)):
        raise ConsumerConfigBlocked("Invalid independent consumer credentials")
    return values


def candidate_config(active, vault_service, *, audience, registered, allow_dormant=False):
    """Add exactly one registered audience; never copy unrelated dormant proofs."""
    if (not isinstance(registered, (set, frozenset)) or not isinstance(audience, str)
            or audience not in registered or "chronicles" not in registered
            or type(allow_dormant) is not bool):
        raise ConsumerConfigBlocked("Registered staging audience required")
    if any(not isinstance(x, dict) or x.get("environment") != "staging"
           for x in (active, vault_service)):
        raise ConsumerConfigBlocked("Staging custody required")
    old, new = _consumers(active, registered), _consumers(vault_service, registered)
    expected = set(old) | {audience}
    if (audience in old or not expected <= set(new)
            or (not allow_dormant and set(new) != expected)
            or any(new[k] != v for k, v in old.items())):
        raise ConsumerConfigBlocked("Vault is not an exact single-consumer extension")
    proof = new[audience][5:]
    if (base64.urlsafe_b64encode(base64.urlsafe_b64decode(proof + "=")).decode().rstrip("=") != proof
            or proof == active.get("signing_seed")):
        raise ConsumerConfigBlocked("Independent canonical consumer proof required")
    ignored = DATABASE_FIELDS | {"consumers"}
    if ({k: v for k, v in active.items() if k not in ignored}
            != {k: v for k, v in vault_service.items() if k not in ignored}):
        raise ConsumerConfigBlocked("Non-database custody changed")
    if active.get("mongo_ca_pem") != "" or active.get("mongo_privilege_mode") != "database-scoped":
        raise ConsumerConfigBlocked("Database-scoped Atlas custody required")
    try:
        app_host, app_user = _connection(active.get("mongo_uri"))
        inv_host, inv_user = _connection(active.get("admin_inventory_mongo_uri"))
    except AtlasConfigurationError:
        raise ConsumerConfigBlocked("Invalid Atlas connection custody") from None
    if app_host != inv_host or app_user == inv_user:
        raise ConsumerConfigBlocked("Independent same-cluster Atlas users required")
    result = deepcopy(active)
    result["consumers"][audience] = new[audience]
    return result
