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

## Dedicated synthetic account and first cutover

The first protected publisher is `portal-protected-cutover.yml`. It must be
explicitly dispatched against reviewed Infra main with an exact live Identity
source SHA, reviewed provider digest and `PROTECT_PORTAL_STAGING_NOW`. The
manual dispatch authorizes the temporary deny-only holding window, one portal
binding and the protected forward release. Rollback may only select that verified
holding deployment, never the older public portal.

Create the independent synthetic account `portal_e2e` using ShadowOps ID staging.
The operator keeps the recovery information privately and sets
`PORTAL_E2E_USERNAME` and `PORTAL_E2E_PASSWORD` (15 or more characters) in
the Infra repository's GitHub Actions **staging environment** secrets. Do not
reuse a game test account, production identity, personal account or a password
stored in source. Neither the account password nor its recovery code belongs in
logs or dispatch inputs. No workflow creates or recovers this user.

A credential-only preflight checks the dedicated account name and password
configuration before allocating the Blender builder. If missing, stop before
build and any cloud API request. This check is not an authenticated receipt.
The post-build publisher logs in to the fixed staging issuer before holding,
checks issuance of a portal-only token, verifies signed-in asset bytes after
publication, and revokes only the synthetic session it created. Missing or
incorrect credentials stop before any Pages mutation. Do not rerun an uncertain
mutation; first observe canonical position, binding and guest denial.

## Resume from already deployed deny-only holding

If a first cutover stopped after the holding deployment but before binding,
observe the current anonymous denial and canonical provider metadata; do not
rerun first cutover or deploy the holding again. Dispatch the same workflow with
`RESUME_PORTAL_STAGING_FROM_HOLDING`, current reviewed Infra SHA, live Identity
SHA and the exact older `holding_sha`. The two first-cutover review digest input
halves are left empty in this mode. The publisher deterministically reconstructs
and verifies the exact holding commit metadata and complete anonymous denial
matrix, requires the portal binding still absent, then continues with one
isolated binding and protected candidate. Provider writes and rollback target
are scoped to the existing staging Pages project. Guest transport or eventual
consistency may warrant a bounded complete re-observation; no individual access
requirement is relaxed. If a binding already exists or holding is foreign, stop
for separate reviewed recovery rather than rotate or guess.

## Resume from already-bound deny-only holding

If a protected candidate was attempted after the binding was configured and
rollback returned to the holding page, obtain a fresh GET-only
`portal-cutover-preflight.yml` receipt. Require the exact older canonical
holding source, `binding=configured-unverified`, and both fail-closed policies.
Dispatch `RESUME_PORTAL_STAGING_BOUND_HOLDING` with that exact holding SHA,
current reviewed Infra SHA, live Identity SHA and both halves of the fresh
review digest. The resume verifies the current provider state, existing Vault
proof and complete holding guest matrix. It **does not patch or rotate** the
binding, reupload the holding or assume the redacted secret is correct; only the
new candidate's actual authenticated receipt can prove its value works. A
failed guest matrix emits finite route categories, methods, status and reason,
rechecks the complete unweakened matrix once, and if still invalid falls back to
the exact previous holding. Rollback acknowledgements, including errors, must
be independently verified through read-only canonical and guest observations.

## Edge convergence after publication or rollback

Canonical provider metadata can move before every edge route has converged.
The prior live attempt showed a mixture of deny-only 404 and protected 401
responses. Require a complete successful unchanged guest matrix and permit
bounded read-only observation of denial/transport inconsistencies over up to
90 seconds (eight full observations maximum). Never retry a production mutation.
An unexpected success/redirect, oversized body or invalid login/bootstrap
content stops immediately and uses the exact verified safe holding rollback.
The last valid sample is not a substitute for a complete current matrix.
Rollback acknowledgement likewise requires convergence of exact canonical
metadata and live holding denial; never replay an uncertain rollback POST.

Changes to the cutover/receipt now trigger the existing protected-main
GET-only preflight with the existing independent inventory-read token, so the
operator can reuse a fresh reviewed digest without a separate manual dispatch.

The authenticated receipt verifies every exact built asset and index, not just
a successful login or a matching manifest. Failures report resource kind,
hashed path identifier, HTTP status, expected and observed size, bounded
content-encoding category and failure reason without exposing protected
filenames, resource bytes or sessions. A temporary denial/transport failure
permits one new complete guest and authenticated observation using a fresh
token for the same synthetic session. Never retry a known byte, cache or
body-size mismatch as transient; those fail immediately to the verified
holding. The protected candidate is not re-uploaded during receipt retries.

For a protected-to-protected update, two additional read-only complete
matrices are allowed, after 5 and 10 seconds, only on the already-classified
authenticated convergence failures. Each retry rechecks the exact canonical
provider tuple, admitted source and issuer before reading with a fresh token
for the same synthetic subject. The 28 Dec catalogue run 52377369494
observed the exact prior index and then an authenticated asset 503; it
restored the exact protected predecessor and proved guest/authenticated
rollback. The third observation is bounded recovery from this exact shape,
not acceptance of stale bytes. Any hard byte/cache/body mismatch, unexpected
guest success, source or canonical drift, or exhausted convergence stops.
The sole upload and sole rollback POST are never replayed.

## Preserve the exact authenticated HTML response

The portal byte receipt is not a normalized HTML comparison. Cloudflare may
rewrite HTML via supported edge features such as analytics and Rocket Loader
(see [response body inspection](https://developers.cloudflare.com/rules/configuration-rules/response-body-inspection/)
and [content compression](https://developers.cloudflare.com/speed/optimization/content/compression/)).
The portal-only generated Worker returns authenticated assets with
`Cache-Control: no-store, no-transform`: the no-store protection remains,
while the no-transform directive requests preservation of the response payload.
The shared game template and guest responses keep their original headers.
No zone-level configuration, unrelated game or production policy is changed.

The read-only Pages plan reports only whether project Web Analytics metadata
was observed, never its tag or token; that observation is not proof of actual
injection or of zone-level settings. If index bytes still differ, bounded
in-memory inspection emits only a finite transformation hint and byte sizes,
not HTML or protected resource contents. The exact expected hash remains the
gate, and a mismatch always fails closed.

## Current signed Identity admission

The automatic protected publisher previously pinned a historical issuer source
in Python. It now resolves the public exact staging release against the latest
actual completed owner-dispatched registered Identity upgrade: the immutable
owner request, exact protected-main ancestry, successful contracts and real
upgrade step/public release observation must agree. The image digest is
independently verified with the protected-main Identity signer attestation,
not a mutable tag. It rechecks the live public source after verification and
again through the existing protected update engine before upload. This fails
closed on a missing/foreign/skipped/ambiguous upgrade, source mismatch or
unverified attestation; a manual legacy change must be reconciled via the
reviewed registered path first. The early read-only admission avoids expensive
builds when the issuer is not proven. There is no new credential, Identity
mutation, rollout or change in protected predecessor/rollback checks.
