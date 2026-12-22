"""Single portal staging Pages binding, gated by live deny-only predecessor.

No standalone CLI or provider authority. The reviewed staging publisher must
supply independent custody, exact protected-source admission and holding proof.
"""
import hmac
import re

import portal_cutover_preflight as cutover
import portal_holding_release as holding
import portal_pages as portal
import portal_identity_ready as identity

PROOF = re.compile(r"soc1_[A-Za-z0-9_-]{43}\Z")


class BindingBlocked(ValueError):
    pass


def _proof(read_custody):
    value = read_custody()
    if not isinstance(value, str) or not PROOF.fullmatch(value):
        raise BindingBlocked("Independent portal staging custody unavailable")
    return value


def bind_holding(reader, writer, *, directory, sha, identity_sha, expected_holding,
                 read_custody, fence, identity_ready=identity.ready,
                 holding_observe=holding.observe):
    """Add exactly one staging-portal-only secret binding; never rotate.

    All authority is provided by the caller's reviewed workflow. An opaque
    holding deployment ID is retained in process, never written to logs.
    """
    if (reader.account != writer.account or not callable(read_custody)
            or not callable(fence)):
        raise BindingBlocked("Independent portal binding prerequisites required")
    fence()
    identity_ready(identity_sha)
    package = holding.verify(directory, sha)
    fresh_holding = holding_observe(directory, sha, reader)
    if (fresh_holding != expected_holding
            or fresh_holding.get("project") != portal.PROJECT
            or fresh_holding.get("source_sha") != sha
            or fresh_holding.get("manifest_sha256") != package["manifest_sha256"]
            or fresh_holding.get("mode") != "deny-only"
            or fresh_holding.get("game_ready") is not False):
        raise BindingBlocked("Exact live deny-only predecessor required")
    initial = cutover.owned_snapshot(reader)
    pair, plan = holding.canonical_holding(initial, package)
    if pair[1] != fresh_holding["deployment_id"] or plan["bound"]:
        raise BindingBlocked("Holding changed or portal binding already configured")
    proof = _proof(read_custody)
    if not hmac.compare_digest(proof, _proof(read_custody)):
        raise BindingBlocked("Portal proof changed before binding")
    # Repeat ownership and policy after reading custody; never patch if a
    # foreign/preview binding appears or the canonical holding changes.
    fresh = cutover.owned_snapshot(reader)
    if holding.canonical_holding(fresh, package) != (pair, plan):
        raise BindingBlocked("Portal configuration changed before binding")
    fence()
    identity_ready(identity_sha)
    path = "/accounts/" + writer.account + "/pages/projects/" + portal.PROJECT
    value = {"deployment_configs": {"production": {"env_vars": {
        cutover.BINDING: {"type": "secret_text", "value": proof}
    }}}}
    # Staging project main-branch mode is named production by Pages. This
    # patch cannot target the production ShadowOps portal or any preview.
    status, result = writer.request("PATCH", path, value)
    if status != 200 or not isinstance(result, dict) or result.get("name") != portal.PROJECT:
        raise BindingBlocked("Portal binding outcome unverified; inspect before retry")
    final = cutover.owned_snapshot(reader)
    observed_pair, observed = holding.canonical_holding(final, package)
    if (observed_pair != pair or not observed["bound"] or observed["config"] != plan["config"]
            or not hmac.compare_digest(proof, _proof(read_custody))):
        raise BindingBlocked("Portal binding observation differs; inspect before retry")
    # Verify that a secret change did not weaken the live deny-only holding.
    if holding_observe(directory, sha, reader) != expected_holding:
        raise BindingBlocked("Holding denial changed after binding; inspect before retry")
    fence()
    return {"project": portal.PROJECT, "source_sha": sha,
            "binding": "configured-unverified", "holding": "verified",
            "identity_source_sha": identity_sha, "publication_authorized": False}
