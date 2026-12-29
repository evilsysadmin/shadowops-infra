"""Read-only predecessor census for the first A1 staging adoption.

No CLI or sudo capability is installed here. The future trusted adapter must
hold the shared registered-backend lock and independently attest the exact
image provenance. This module never sees container environment variables,
credentials, arbitrary paths or raw Docker output in its returned receipt.
"""
from __future__ import annotations

import a1_runtime_shadow as shadow
import project_registered_backend as backend
import project_registered_backend_host_plan as host

PROJECT = "tactics-of-matthias"
# Backward-compatible aliases for the installed V1/V2 reader tests and callers.
AdoptionBlocked=host.AdoptionBlocked
ID=host.RUNTIME_ID
require=host.runtime_require
CONTAINER_FIELDS=host.CONTAINER_FIELDS
IMAGE_FIELDS=host.IMAGE_FIELDS
projection=host.projection
census=host.runtime_census
verify_service=host.verify_service
inspect=host.inspect
list_rows=host.list_rows


def observe(*, root=shadow.ROOT, runner=host.docker, ready=backend.verify_local_api):
    """Fixed read-only candidate for eventual installed observer; never authorize."""
    desired = shadow.desired(root)
    return observe_predecessor(desired["source_sha"], desired["image_digest"], desired["contract_digest"],
                               root=root, runner=runner, ready=ready)


def observe_predecessor(shadow_source, digest, contract, *, root, runner=host.docker,
                        ready=backend.verify_local_api):
    """Use a trusted, root-owned first-release receipt rather than caller input.

    The installed reader can observe changing source/digest without reinstalling.
    The host entrypoint must validate custody of the receipt and hold the lock.
    This library still makes no authorization or signature claim.
    """
    require(isinstance(shadow_source,str) and backend.SHA.fullmatch(shadow_source)
            and isinstance(digest,str) and backend.DIGEST.fullmatch(digest)
            and isinstance(contract,str) and backend.DIGEST.fullmatch(contract), "invalid-predecessor-receipt")
    host.runtime_projection(PROJECT,shadow_source,digest,root,runner=runner,ready=ready)
    return {"schema": 1, "project": PROJECT, "environment": "staging", "source_sha": shadow_source,
            "digest": digest, "contract_digest": contract,
            "runtime_projection": "matched", "ready": True, "publisher": "legacy-registered-backend",
            "provenance": "not-verified", "custody": "not-verified", "authenticated_gameplay": "not-verified",
            "mutation_authorized": False, "writes": 0}
