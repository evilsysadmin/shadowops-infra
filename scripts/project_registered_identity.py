"""Descriptor-driven staging Identity candidate policy for future host adapters.

No Vault access, secret creation, filesystem writes, host transition or CLI.
Only a trusted locked host adapter may supply private active/Vault configs.
Registration and successful derivation do not authorize an activation.
"""
from copy import deepcopy
from functools import partial
import re

import project_onboarding as onboarding
from identity_staging_bundle import LEGACY_CONSUMERS
from identity_staging_atlas_consumer_config import (
    candidate_config as derive_candidate, ConsumerConfigBlocked,
)


class RegisteredIdentityBlocked(ValueError):
    pass


ORIGIN = re.compile(r"https://staging\.[a-z][a-z0-9-]*\.shadowops\.dpdns\.org\Z")
PENDING = "explicit-opt-in-required-not-activated"
# The Infra-owned portal is the sole root staging-host consumer. It is not a
# game descriptor and must never acquire generic game publication authority.
PORTAL_AUDIENCE = "universe-portal"
PORTAL_ORIGIN = "https://staging.shadowops.dpdns.org"
LEGACY_RUNTIME_AUDIENCES = LEGACY_CONSUMERS | {"chess-studio"}
MAX_RUNTIME_CONSUMERS = 25
# protected-web-v1 keeps audience == project. A private R2 project
# may register a shorter audience, which is always its hostname label.
# The Vite profile uses the same reviewed consumer/custody transition.
PROFILES = ("protected-web-v1", "private-r2-godot-v1", "private-r2-vite-v1")
AUDIENCE_ALIAS_PROFILES = ("private-r2-godot-v1", "private-r2-vite-v1")


def _eligible(name, item):
    """Reviewed descriptor whose audience owns exactly its staging hostname."""
    profile = item.get("release", {}).get("profile")
    audience = item["identity"]["audience"]
    return (name != "tactical-shadowops" and profile in PROFILES
            and (audience == name or profile in AUDIENCE_ALIAS_PROFILES)
            and audience not in LEGACY_RUNTIME_AUDIENCES and len(audience) <= 45
            and "https://" + item["frontend"]["hostname"]
            == "https://staging." + audience + ".shadowops.dpdns.org")


def _descriptor(catalog, key):
    """Resolve a project or its audience; any ambiguity is refused."""
    matches = sorted(name for name, item in catalog.items()
                     if name == key or item["identity"]["audience"] == key)
    if len(matches) != 1:
        return None, None
    return matches[0], catalog[matches[0]]


def _registry(root):
    contract = onboarding.load_json(root / "config/identity/platform-contract.json")
    try:
        stage = contract["environments"]["staging"]
        consumers = stage["consumers"]
    except (KeyError, TypeError):
        raise RegisteredIdentityBlocked("Invalid staging Identity registry") from None
    if (stage.get("issuer") != "https://id-staging.shadowops.dpdns.org"
            or not isinstance(consumers, list)):
        raise RegisteredIdentityBlocked("Invalid staging Identity registry")
    records, origins = {}, set()
    for consumer in consumers:
        if not isinstance(consumer, dict):
            raise RegisteredIdentityBlocked("Invalid staging consumer")
        audience, origin = consumer.get("audience"), consumer.get("origin")
        if (not onboarding.matches(onboarding.SLUG, audience)
                or not isinstance(origin, str)
                or (origin != PORTAL_ORIGIN if audience == PORTAL_AUDIENCE
                    else not ORIGIN.fullmatch(origin))
                or audience in records or origin in origins):
            raise RegisteredIdentityBlocked("Invalid or duplicate staging consumer")
        records[audience] = dict(consumer)
        origins.add(origin)
    return records


class ConsumerPolicy:
    """Snapshot of reviewed registration, for use by a future host adapter."""

    def __init__(self, project, *, root=onboarding.ROOT):
        try:
            catalog = onboarding.catalog(root)
            descriptor = catalog.get(project)
            records = _registry(root)
        except onboarding.OnboardingError:
            raise RegisteredIdentityBlocked("Invalid project catalog") from None
        if project == PORTAL_AUDIENCE:
            # No descriptor, generic publisher or caller-selected hostname.
            if descriptor is not None or any(
                    item["identity"]["audience"] == PORTAL_AUDIENCE for item in catalog.values()):
                raise RegisteredIdentityBlocked("Portal cannot be a game descriptor")
            audience, origin = PORTAL_AUDIENCE, PORTAL_ORIGIN
        else:
            project, descriptor = _descriptor(catalog, project)
            if descriptor is None or project == "tactical-shadowops" or (
                    descriptor.get("release", {}).get("profile") not in PROFILES):
                raise RegisteredIdentityBlocked("No eligible registered staging application")
            if not _eligible(project, descriptor):
                raise RegisteredIdentityBlocked("Explicit pending staging registration required")
            audience = descriptor["identity"]["audience"]
            origin = "https://" + descriptor["frontend"]["hostname"]
        entry = records.get(audience, {})
        if entry.get("origin") != origin or entry.get("status") != PENDING:
            raise RegisteredIdentityBlocked("Explicit pending staging registration required")
        self.project = project
        self.audience = audience
        self.origin = origin
        self._callbacks = {name: record["origin"] + "/?shadowops=central"
                           for name, record in records.items()}
        self._registered_origins = {}
        for name, item in catalog.items():
            other = item["identity"]["audience"]
            record = records.get(other, {})
            expected = "https://staging." + other + ".shadowops.dpdns.org"
            if (_eligible(name, item) and _descriptor(catalog, other)[0] == name
                    and record.get("origin") == expected and record.get("status") == PENDING):
                self._registered_origins[other] = expected
        portal = records.get(PORTAL_AUDIENCE, {})
        if (PORTAL_AUDIENCE not in catalog and portal.get("origin") == PORTAL_ORIGIN
                and portal.get("status") == PENDING):
            self._registered_origins[PORTAL_AUDIENCE] = PORTAL_ORIGIN
        self._derive = partial(derive_candidate, audience=audience,
                               registered=frozenset(records), allow_dormant=True)

    def _runtime_origins(self, consumers):
        if not isinstance(consumers, dict) or not 0 < len(consumers) <= MAX_RUNTIME_CONSUMERS:
            raise RegisteredIdentityBlocked("Invalid runtime consumer inventory")
        added = set(consumers) - LEGACY_RUNTIME_AUDIENCES
        if not added <= set(self._registered_origins):
            raise RegisteredIdentityBlocked("Unreviewed runtime origin")
        return {name: self._registered_origins[name] for name in sorted(added)}

    def callbacks_for(self, config):
        if not isinstance(config, dict) or config.get("environment") != "staging":
            raise RegisteredIdentityBlocked("Staging consumer config required")
        consumers = config.get("consumers")
        if (not isinstance(consumers, dict) or not consumers
                or not set(consumers) <= set(self._callbacks)):
            raise RegisteredIdentityBlocked("Unknown staging consumer")
        if config.get("registered_origins", {}) != self._runtime_origins(consumers):
            raise RegisteredIdentityBlocked("Registered runtime origins differ from catalog")
        return {name: self._callbacks[name] for name in sorted(consumers)}

    def callback_for(self, audience):
        if not isinstance(audience, str) or audience not in self._callbacks:
            raise RegisteredIdentityBlocked("Unknown staging consumer")
        return self._callbacks[audience]

    def candidate_config(self, active, vault_service):
        """Add exactly one independently provisioned proof; preserve Atlas custody."""
        previous = self.callbacks_for(active)
        if not isinstance(vault_service, dict) or "registered_origins" in vault_service:
            raise RegisteredIdentityBlocked("Vault service must not supply runtime origins")
        if not isinstance(vault_service.get("consumers"), dict):
            raise RegisteredIdentityBlocked("Invalid Vault consumer inventory")
        self._runtime_origins(vault_service["consumers"])
        base = deepcopy(active)
        base.pop("registered_origins", None)
        try:
            result = self._derive(base, vault_service)
        except ConsumerConfigBlocked:
            raise RegisteredIdentityBlocked("Consumer custody derivation blocked") from None
        origins = self._runtime_origins(result["consumers"])
        if origins:
            result["registered_origins"] = origins
        wanted = self.callbacks_for(result)
        if wanted != {**previous, self.audience: self.origin + "/?shadowops=central"}:
            raise RegisteredIdentityBlocked("Unexpected callback transition")
        return result

    def plan(self):
        """Public registration intent only; no secret values or live-state claims."""
        return {"project": self.project, "environment": "staging",
                "audience": self.audience, "callback": self.origin + "/?shadowops=central",
                "credential_binding": "SHADOWOPS_" + self.audience.upper().replace("-", "_")
                                      + "_SERVICE_CREDENTIAL",
                "custody": "not-verified", "activation": "not-executed",
                "publication_authorized": False}
