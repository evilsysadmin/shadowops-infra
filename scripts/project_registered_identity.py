"""Descriptor-driven staging Identity candidate policy for future host adapters.

No Vault access, secret creation, filesystem writes, host transition or CLI.
Only a trusted locked host adapter may supply private active/Vault configs.
Registration and successful derivation do not authorize an activation.
"""
from functools import partial
import re

import project_onboarding as onboarding
from identity_staging_atlas_consumer_config import (
    candidate_config as derive_candidate, ConsumerConfigBlocked,
)


class RegisteredIdentityBlocked(ValueError):
    pass


ORIGIN = re.compile(r"https://staging\.[a-z][a-z0-9-]*\.shadowops\.dpdns\.org\Z")
PENDING = "explicit-opt-in-required-not-activated"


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
                or not isinstance(origin, str) or not ORIGIN.fullmatch(origin)
                or audience in records or origin in origins):
            raise RegisteredIdentityBlocked("Invalid or duplicate staging consumer")
        records[audience] = dict(consumer)
        origins.add(origin)
    return records


class ConsumerPolicy:
    """Snapshot of reviewed registration, for use by a future host adapter."""

    def __init__(self, project, *, root=onboarding.ROOT):
        try:
            descriptor = onboarding.catalog(root).get(project)
            records = _registry(root)
        except onboarding.OnboardingError:
            raise RegisteredIdentityBlocked("Invalid project catalog") from None
        if (descriptor is None or project == "tactical-shadowops"
                or descriptor.get("release", {}).get("profile") != "protected-web-v1"):
            raise RegisteredIdentityBlocked("No eligible registered staging application")
        audience = descriptor["identity"]["audience"]
        origin = "https://" + descriptor["frontend"]["hostname"]
        entry = records.get(audience, {})
        if (audience != project or len(audience) > 45
                or entry.get("origin") != origin or entry.get("status") != PENDING):
            raise RegisteredIdentityBlocked("Explicit pending staging registration required")
        self.project = project
        self.audience = audience
        self.origin = origin
        self._callbacks = {name: record["origin"] + "/?shadowops=central"
                           for name, record in records.items()}
        self._derive = partial(derive_candidate, audience=audience,
                               registered=frozenset(records), allow_dormant=True)

    def callbacks_for(self, config):
        if not isinstance(config, dict) or config.get("environment") != "staging":
            raise RegisteredIdentityBlocked("Staging consumer config required")
        consumers = config.get("consumers")
        if (not isinstance(consumers, dict) or not consumers
                or not set(consumers) <= set(self._callbacks)):
            raise RegisteredIdentityBlocked("Unknown staging consumer")
        return {name: self._callbacks[name] for name in sorted(consumers)}

    def callback_for(self, audience):
        if not isinstance(audience, str) or audience not in self._callbacks:
            raise RegisteredIdentityBlocked("Unknown staging consumer")
        return self._callbacks[audience]

    def candidate_config(self, active, vault_service):
        """Add exactly one independently provisioned proof; preserve Atlas custody."""
        try:
            result = self._derive(active, vault_service)
        except ConsumerConfigBlocked:
            raise RegisteredIdentityBlocked("Consumer custody derivation blocked") from None
        previous = self.callbacks_for(active)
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
