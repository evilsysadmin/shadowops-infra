# ShadowOps Universe · protected staging Pages transition

- **Owner**: `evilsysadmin/shadowops-infra` exclusively.
- **Staging FQDN**: https://staging.shadowops.dpdns.org
- **Dedicated Pages project**: `shadowops-universe-staging` / `shadowops-universe-staging.pages.dev`
- **Identity audience**: `universe-portal`, isolated from game audiences. The reviewed Worker is generated from Infra source, requires real Identity validation, and denies aliases and unauthenticated assets.

During the Identity transition, a relevant protected-main push or manual main dispatch builds and verifies a sealed candidate only. Pull requests run offline contracts; building never authorizes publication. It has read-only GitHub permissions, no Cloudflare environment secrets, no Pages publication, and no public build artifact or production promotion receipt. A successful candidate prints `SHADOWOPS_PORTAL_PROTECTED_CANDIDATE_PREPARED` with its exact source SHA and manifest digest, **not** a live deployment.

The previous public static publisher is intentionally unavailable while protection is incomplete. Do not use CI success, the old public readiness marker, or a candidate receipt as protected staging proof. Prior live staging bytes remain unchanged.

Before enabling a protected publisher, verify the registered staging audience, signed Identity image, scoped runtime binding, compatible existing consumers and backup/rollback. Publish only to the dedicated Pages project from reviewed main with a fresh exact candidate. Check canonical guest shell, asset and alias denial; verify an authorized synthetic session can read the exact release and assets. Re-audit owned Pages history (read-only `portal-identity-audit.yml`); an incomplete inventory is not complete coverage. Cloudflare preview restriction is independent of the canonical ShadowOps ID gate. Do not delete historical versions or broaden policies to other projects without explicit review.

The owner-specific preflight remains GET-only: `python3 scripts/portal_pages.py preflight` with existing authorized staging credentials. Legacy public verification is not a protected release verifier.

**Production/root** `shadowops.dpdns.org` remains separate. No apex changes or promotion are authorized by this workflow; the protected manifest cannot be admitted by the old root publisher. Preserve a sealed, authenticated rollback rather than republishing an unprotected static copy.
