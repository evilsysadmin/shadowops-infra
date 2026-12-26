"""Shared single-audience staging candidate derivation; pure, no host authority."""
import base64
from copy import deepcopy
import re
from urllib.parse import urlsplit

from identity_staging_atlas import _connection, normalize_atlas_uri, AtlasConfigurationError

DATABASE_FIELDS = frozenset({
    "mongo_uri", "admin_inventory_mongo_uri", "mongo_ca_pem", "mongo_privilege_mode",
})
LIFECYCLE_FIELDS=frozenset({"admin_lifecycle_enabled","admin_lifecycle_mongo_uri"})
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


def validate_active_atlas(active,supplied):
    """Preserve scoped lifecycle custody, never acquire writer from game Vault."""
    if (active.get("mongo_ca_pem")!="" or type(active.get("admin_lifecycle_enabled",False)) is not bool
            or supplied.get("admin_lifecycle_enabled",False) is not False
            or supplied.get("admin_lifecycle_mongo_uri","")!=""):
        raise ConsumerConfigBlocked("Unreviewed lifecycle custody")
    mode=active.get("mongo_privilege_mode","")
    writer=active.get("admin_lifecycle_mongo_uri","")
    try:
        runtime=active.get("mongo_uri")
        inventory=active.get("admin_inventory_mongo_uri")
        app_host,app_user=_connection(runtime)
        inv_host,inv_user=_connection(inventory)
        if app_host!=inv_host or app_user==inv_user:
            raise ConsumerConfigBlocked("Independent same-cluster Atlas users required")
        if mode=="database-scoped":
            if writer or active.get("admin_lifecycle_enabled",False):
                raise ConsumerConfigBlocked("Database scoped writer forbidden")
        elif mode=="":
            # Only the reviewed writer-bearing scoped runtime is a supported
            # active predecessor. Mere missing privilege flag is not enough.
            writer_host,writer_user=_connection(writer)
            if (normalize_atlas_uri(writer)!=writer or writer_host!=app_host
                    or len({app_user,inv_user,writer_user})!=3
                    or len({urlsplit(uri).password for uri in (runtime,inventory,writer)})!=3):
                raise ConsumerConfigBlocked("Independent scoped lifecycle writer required")
        else:
            raise ConsumerConfigBlocked("Unreviewed Atlas privilege mode")
    except (AtlasConfigurationError,TypeError):
        raise ConsumerConfigBlocked("Invalid Atlas connection custody") from None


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
    ignored = DATABASE_FIELDS | LIFECYCLE_FIELDS | {"consumers"}
    if ({k: v for k, v in active.items() if k not in ignored}
            != {k: v for k, v in vault_service.items() if k not in ignored}):
        raise ConsumerConfigBlocked("Non-database custody changed")
    validate_active_atlas(active,vault_service)
    result = deepcopy(active)
    result["consumers"][audience] = new[audience]
    return result
