# Tactical ShadowOps staging — first authenticated release

Use the existing ShadowOps staging environment and OCI A1 Identity service. Static Phaser assets are delivered by dedicated Cloudflare Pages, like Football and Snooker; the private persistence API belongs on the existing A1. No new VM, public guest deployment, Access policy, or production environment.

1. Merge the source CI artifact PR and staging Identity consumer PR after green checks. Activate the **tactical** consumer using the existing protected Identity staging operator flow (unique Vault service proof); verify the real login callback for staging.tactical.shadowops.dpdns.org before Pages writes. Do not reuse a sibling credential.
2. In Infra's protected staging environment, configure **TACTICAL_SOURCE_READ_TOKEN** with read-only Contents and Actions permissions restricted to the private evilsysadmin/tactical-shadowops repository. Do not make the game repo public and never commit or paste the token. Existing OCI/Cloudflare staging credentials are reused.
3. The Tactical delivery workflow runs on Infra delivery changes, on an immediate `mode=release` dispatch after successful Tactical main CI, or on explicit manual recovery. There is no scheduled publisher. Reconcile skips publication if current; manual `mode=publish` retains first-activation and force-publish behavior. For existing staging, reconcile selects the closest eligible green main ancestor strictly forward from the deployed SHA. First activation and explicit force-publish retain exact green main admission. It creates the dedicated project only if ownership is unambiguous, installs the reviewed Worker and unique proof, confirms Pages aliases deny access, binds only the exact domain/DNS, checks guest denial and exact canonical SHA. Source repository code is never executed in the privileged publisher.
4. Sign in with an existing staging account and exercise actual game load, F5, SSO/logout and denial on a second browser. A green deploy is not authenticated user acceptance. The initial local progress remains device-local; Mongo integration is a separate private origin rollout and must not gate the initial playable staging.

No cloud changes occur on PRs. No actual deployment or provisioned credentials are claimed by this document.

## Existing Atlas Identity activation boundary

Provisioning the Tactical Vault entry is not equivalent to activating the
running issuer. The existing Star Adventures release is deliberately pinned
and its rollback configuration must remain untouched. The offline
identity_staging_atlas_tactical_config.candidate_config contract derives a
separate candidate from the **actual active Atlas config**, preserving its
database connections, signing/TLS custody, and every existing consumer.
A Vault map that differs by anything other than Tactical is rejected.

Before activation, the trusted host operator still needs a reviewed candidate
configuration path, release policy/rollback pair, installed host wrapper and
a SHA/digest admitted by the existing protected Identity CI. No generic deploy,
Star Adventures pin reuse, or in-place editing of an active config is approved
by this PR. Verify live Tactical login and all existing audiences before
declaring activation complete. This helper is offline only; it does not install
or invoke host code.

## Minimal first-publication operator checklist

- [Protected staging environment](https://github.com/evilsysadmin/shadowops-infra/settings/environments):
  configure the repository-specific `TACTICAL_SOURCE_READ_TOKEN` (Contents read,
  Actions read). Never paste its value into an issue, PR or log.
- [Identity staging operations](https://github.com/evilsysadmin/shadowops-infra/actions/workflows/identity-staging-operations.yml):
  dispatch `provision` with `tactical_consumer=enable`, all other consumer inputs
  preserved. This establishes Vault custody only; the Atlas candidate activation
  described above remains a separate trusted-host operation.
- [Tactical source CI](https://github.com/evilsysadmin/tactical-shadowops/actions/workflows/ci.yml):
  require a successful main push including the distribution preflight and uploaded
  exact-SHA artifact. PR-only success is not a publication receipt.
- [Tactical staging delivery](https://github.com/evilsysadmin/shadowops-infra/actions/workflows/tactical-staging.yml):
  after live Identity readiness, explicitly dispatch `mode=reconcile` for first activation.
  Inspect the exact release and guest-denial receipts, then perform authenticated
  acceptance at the canonical hostname.

Do not wait for the private Mongo backend to complete the first playable release.

## Verify without redeploying

After initial DNS/TLS provisioning, use the protected publisher's manual verify
mode to test existing routing, guest denial on actual Pages aliases and the
custom hostname, and canonical production source alignment without any cloud
writes or new upload. Example:

```bash
gh workflow run tactical-staging.yml -R evilsysadmin/shadowops-infra --ref main \
  -f mode=verify -f expected_sha=18b5e4659f61ce63e168241e88bdc6a172620c99
```

Omit expected_sha to require current Tactical main instead. A historical SHA
can verify the existing release but does not establish that it is current.
This mode does not prove signed-in gameplay or save persistence. The normal
publish mode still requires current green main and never accepts expected_sha.

## Immediate source CI handoff

The source repository signals only this staging workflow on `main` with `mode=release`. Configure `SHADOWOPS_INFRA_ACTIONS_TOKEN` in the Tactical source repository using the same scoped Actions-write-on-Infra credential pattern as Football and Chronicles. No Cloudflare, OCI, or source-read credentials belong in the source signal. Infra independently admits an immutable forward candidate from successful main push CI and retains all existing Identity, ownership and guest denial gates. Dispatch is not evidence of publication; inspect `TACTICAL_STAGING_PUBLISHED_SHA_VERIFIED`. If the token is missing or the signal fails, repair the credential and use explicit recovery; no scheduled fallback remains.

## Authenticated continuity acceptance (manual release window)

The protected `tactical-live-continuity.yml` is an acceptance test, not a
health watchdog. It must observe an actual release change in an already
signed-in browser and prove continuity for at least 90 seconds, including
session renewal and token exchange. A healthy session without a release is
`inconclusive-no-release`, not acceptance.

With `TACTICAL_CANARY_ENABLED=true` and the existing dedicated canary
credentials in the protected environment, explicitly dispatch the observer on
Infra main. Wait for its baseline receipt, then arrange the planned release
through the normal admitted source CI or explicit release workflow. The
observer never dispatches a publisher, and its 900-second window remains
unchanged. No scheduled window or new credentials are required. Independent
read-only health monitoring remains separate.

## Manual recovery when the source signal is unavailable

For existing staging, request reconciliation, not a forced republish. An eligible
green ancestor ahead of canonical is sufficient, even when HEAD CI is pending:

```bash
gh workflow run tactical-staging.yml -R evilsysadmin/shadowops-infra --ref main \
  -f mode=reconcile
```

This works independently of the source-side dispatch secret. The protected
publisher resolves current main and pins the eligible forward candidate SHA,
run, artifact and digest. No eligible forward candidate means no upload;
invalid evidence remains fail-closed. Source main may advance. The original
CI run must be within 48 hours. Use current Infra revision for retries; the
publisher tolerates only proven Markdown-only advancement under docs/. Confirm the publish job's exact canonical SHA
receipt (or a current/no-op plan) rather than the workflow conclusion alone.
Neither reconciliation nor verification requires editing DNS or Identity policy.

### Recovery without workflow-dispatch access

A maintainer can re-run an existing protected reconciliation job from an
eligible execution on the **current Infra main SHA** if the event and mode
are suitable for reconciliation. Never re-run a force-publish or verify-only
job as a substitute. An eligible green forward candidate is sufficient;
confirm the canonical SHA receipt afterward. If Infra has advanced or
no eligible run exists, use a fresh dispatch on Infra `main` with
`mode=release` for existing staging; a reviewed change to this runbook also
triggers the existing protected delivery workflow on merge. Never re-run
the old Infra revision. `TACTICAL_INFRA_FRESH_RUN_REQUIRED` identifies an
ancestrally verified replacement seen by a fresh second read. It does not
authorize the old job to proceed. The bounded recovery below can request one
fresh run in `release` mode and re-admit the same source independently. Do not add a temporary privileged
workflow, bypass artifact admission, or change DNS to recover a release.

A missing source-side `SHADOWOPS_INFRA_ACTIONS_TOKEN` is a handoff failure,
not evidence that the staging publisher itself failed. Restore the scoped
Actions-write credential separately; manual Infra dispatch does
not depend on it.

### Automatic recovery for an Infra revision conflict

A failed first-attempt existing-staging release may request one fresh
`mode=release` workflow on Infra main if the pre-write revision fence
emitted a confirmed successor and that revision is still current.
The recovery job uses only the repository's short-lived workflow token
with Actions write; it has no deployment secrets. The child checks the
expected Infra revision and the same Tactical source SHA, performs independent admission, can no-op, and
cannot request another recovery. Manual publish, verify, onboarding and
reruns do not enter this path. If Tactical main has advanced before recovery,
the recovery stops instead of silently publishing a different source. This is
not the complete queued exact-candidate delivery migration: the publisher can
accept an exact `source_sha` in `release` mode, but the existing source notifier
must be migrated separately before normal signals preserve it. Further Infra movement can still require manual
recovery. If the dispatch result is uncertain, inspect
the run rather than retrying. This is not a rollback or a login check.

### Reconciliation evidence when several projects share Infra

Before selecting a retry, check both the workflow identity (Tactical protected
staging delivery, job `publish`) and its Infra head SHA. A successful scheduled
Chronicles/Football delivery on the same Infra revision is not a Tactical
publication receipt and must not be retried for Tactical. When dispatch is
unavailable, a reviewed Tactical runbook change can trigger the existing
path-filtered main push workflow without introducing a second publisher.
Check the admitted Tactical candidate artifact and the canonical release receipt;
record the exact source SHA and whether the operation was a publish or no-op.

## Central source admission

The publish step uses the Infra-owned `protected-web-v1` catalog policy.
Repository and artifact-run provenance are mandatory; missing evidence stops
publication without a legacy fallback. Existing package and deployment gates
remain in force. A successful strict metadata admission is logged as
`TACTICAL_STRICT_RELEASE_ADMITTED` (exact-main) or `TACTICAL_PROMOTION_SELECTION`
(forward promotion). Neither proves deployment. Require matching source and
deployed SHA in `TACTICAL_STAGING_PUBLISHED_SHA_VERIFIED`. A no-op is not a new release.

If Pages accepted an upload but the run failed on a later check, do not infer
that staging is unchanged or force another upload. A normal existing-only
reconciliation of the same source can confirm it without an upload: look for
`TACTICAL_STAGING_CURRENT_SHA_VERIFIED` with matching full SHAs. This marks
the read-only plan's observation (Identity, guest denial and canonical SHA),
not a new release, a Worker refresh, or authenticated gameplay. A blocked
guest probe, missing deployment, or mismatched SHA cannot emit this marker.

## First verified forward promotion

Run [48661280558](https://github.com/evilsysadmin/shadowops-infra/actions/runs/48661280558)
promoted `ac63df4acd21f7cab7b587d35276e0645e3789c1` on 2026-12-10 while main
was `7e07b91f0262d079fbca0aecd07c0270c9ec4c67`. Both Infra fences, guest denial,
public Identity login/JWKS and canonical verification passed. Authenticated
continuity was not tested; see #889 and [promotion contract](immutable-release-promotion.md).


### Independent publisher revision changes

The Tactical revision fence runs before Pages provisioning and again immediately before publication. Exact Infra main is preferred. A complete forward-only GitHub comparison may also admit Markdown-only changes or modifications to the explicit reviewed Pawn-only paths in `tactical_infra_revision.py` (`mode=project-isolated`). This prevents a Pawn Action Worker refresh from invalidating an unrelated Tactical run. Changes to shared admission, packaging, Identity, project descriptors, Tactical code, unknown paths, additions/removals/renames in the isolated scope, duplicate/truncated comparison entries or another main advancement still block. The existing source admission, canonical deployment and guest/Identity checks remain mandatory. No broad path-prefix exemption or cross-project credential changes.


### Normal releases versus infrastructure activation

The existing registered `protected-web-v1` source, automatic green-main signal, explicit reconcile and `make onboard-game PROJECT=tactical-shadowops MODE=apply` share the same Tactical reconciler. A forward admitted promotion (`promotion=true`) or Worker refresh (`promotion=refresh`) now uses the existing owned staging deployment: read-only domain, private policy, exact binding metadata, Identity public readiness and guest denial, pinned canonical/artifact fences, one Pages publication and read-only postflight. No Pages project ensure, secret PATCH, DNS attach, or OCI SDK installation on these regular delivery paths. First activation and the explicit legacy force-publish path retain configuration authority (`promotion=false`); this is not permission to repair missing bindings during an ordinary release. Missing or foreign infrastructure fails closed. No new tokens, no R2 migration, and no production changes.


### Release-only automation

`mode=release` is the default protected Tactical workflow mode for an existing staging deployment. It uses the same registered source and pinned promotion/Worker-refresh adapter as explicit `mode=reconcile`, but refuses absent infrastructure. Infra push and source CI wakeups also use the existing-only plan. Use `make onboard-game PROJECT=tactical-shadowops MODE=apply` (explicit `mode=reconcile`) for first activation. The source CI signal now requests `mode=release`. No new workflow or credential is needed. A missing deployment or unsafe binding is an explicit activation/repair issue, not permission for routine CI to provision resources.
