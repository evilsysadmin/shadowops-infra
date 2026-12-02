# Tactical ShadowOps staging — first authenticated release

Use the existing ShadowOps staging environment and OCI A1 Identity service. Static Phaser assets are delivered by dedicated Cloudflare Pages, like Football and Snooker; the private persistence API belongs on the existing A1. No new VM, public guest deployment, Access policy, or production environment.

1. Merge the source CI artifact PR and staging Identity consumer PR after green checks. Activate the **tactical** consumer using the existing protected Identity staging operator flow (unique Vault service proof); verify the real login callback for staging.tactical.shadowops.dpdns.org before Pages writes. Do not reuse a sibling credential.
2. In Infra's protected staging environment, configure **TACTICAL_SOURCE_READ_TOKEN** with read-only Contents and Actions permissions restricted to the private evilsysadmin/tactical-shadowops repository. Do not make the game repo public and never commit or paste the token. Existing OCI/Cloudflare staging credentials are reused.
3. The Tactical delivery workflow runs automatically on Infra delivery changes and every 15 minutes; manual dispatch recovers incomplete first activation. It admits the exact green game main push artifact, creates the dedicated project only if ownership is unambiguous, installs the reviewed Worker and unique proof, confirms Pages aliases deny access, binds only the exact domain/DNS, checks guest denial and exact canonical SHA. Source repository code is never executed in the privileged publisher.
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
