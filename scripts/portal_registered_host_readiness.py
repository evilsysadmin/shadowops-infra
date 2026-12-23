"""Root-only, read-only registered custody reader compatibility proof.

Used for the portal and for any other registered staging project. A synthetic
proof is used only in an in-memory copy if the project's custody does not yet
exist. No Vault writes, config staging, activation, or credential output.
"""
from copy import deepcopy
import base64

from identity_staging_host_catalog import trusted_catalog_root, validate_reader_bundle
from identity_staging_registered_reader_policy import verify_installation
from identity_staging_bundle import service_config
from project_registered_identity_transition import ReleasePolicy
from radar_atlas_host_observation import HostObservation, run
from radar_atlas_private_config import PrivateConfig

PORTAL = "universe-portal"


class PortalReaderBlocked(ValueError):
    pass


def prospective_portal_config(active, bundle, *, root, reader=validate_reader_bundle):
    return prospective_registered_config(active, bundle, root=root, project=PORTAL, reader=reader)


def prospective_registered_config(active, bundle, *, root, project, reader=validate_reader_bundle):
    policy = ReleasePolicy(project, root=root).consumer
    audience = policy.audience
    reader(bundle)
    proposed = deepcopy(bundle)
    existing = audience in proposed["consumers"]
    if not existing:
        # Non-random fixture, intentionally never stored or sent to Identity.
        # Avoid collisions with any existing service proof.
        for n in range(1, 256):
            sample = "soc1_" + base64.urlsafe_b64encode(bytes([n])*32).decode().rstrip("=")
            if (sample not in proposed["consumers"].values()
                    and sample[5:] not in {proposed["signing_seed"], proposed["backup_key"].rstrip("=")}):
                proposed["consumers"][audience] = sample
                break
        else:
            raise PortalReaderBlocked("Synthetic compatibility test unavailable")
    reader(proposed)
    supplied = service_config(proposed, registered_root=root)
    policy.callbacks_for(active)
    if audience in active["consumers"]:
        if not existing:
            raise PortalReaderBlocked("Active registered custody is missing")
        old = deepcopy(active)
        del old["consumers"][audience]
        origins = old.get("registered_origins", {})
        origins.pop(audience, None)
        if not origins:
            old.pop("registered_origins", None)
        if policy.candidate_config(old, supplied) != active:
            raise PortalReaderBlocked("Active registered custody differs")
    else:
        candidate = policy.candidate_config(active, supplied)
        if set(candidate["consumers"]) != set(active["consumers"]) | {audience}:
            raise PortalReaderBlocked("Unexpected prospective consumer inventory")
    # Return only state, never the derived config or synthetic proof.
    return {"custody_present": existing, "active": audience in active["consumers"]}


def verify_host_readers(**kwargs):
    return verify_registered_host_readers(PORTAL, **kwargs)


def verify_registered_host_readers(project, *, vault, local_reader, prepare, root=None,
                                   runner=run, verify_code=verify_installation,
                                   observer_factory=HostObservation, custody_factory=PrivateConfig,
                                   reader=validate_reader_bundle):
    root = trusted_catalog_root() if root is None else root
    installed = verify_code(root)
    policy = ReleasePolicy(project, root=root)
    observation = observer_factory(runner, registered_policy=policy)
    previous = observation.observe()
    custody = custody_factory(prepare, candidate_source=policy.candidate_config,
                              registered_policy=policy)
    active = custody.load(previous["config"])
    bundle = local_reader.read_bundle(vault, registered_root=root)
    status = prospective_registered_config(active, bundle, root=root, project=project, reader=reader)
    callbacks = policy.consumer.callbacks_for(active)
    if (observation.public_sha() != previous["source_sha"]
            or observation.callbacks_ready(callbacks) is not True
            or observation.observe() != previous
            or custody.load(previous["config"]) != active
            or local_reader.read_bundle(vault, registered_root=root) != bundle
            or verify_code(root) != installed):
        raise PortalReaderBlocked("Registered reader observation changed")
    return {"reader_sha": installed["source_sha"], "reader_files": installed["files"],
            "identity_source_sha": previous["source_sha"], "identity_digest": previous["digest"],
            "custody_present": status["custody_present"], "active": status["active"],
            # The portal keeps its reviewed receipt; other projects are named.
            **({"status": "portal-reader-compatible"} if project == PORTAL else
               {"status": "registered-reader-compatible", "project": policy.consumer.project}),
            "activation_performed": False}
