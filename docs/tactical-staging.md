# Tactical ShadowOps staging — first authenticated release

Use the existing ShadowOps staging environment and OCI A1 Identity service. Static Phaser assets are delivered by dedicated Cloudflare Pages, like Football and Snooker; the private persistence API belongs on the existing A1. No new VM, public guest deployment, Access policy, or production environment.

1. Merge the source CI artifact PR and staging Identity consumer PR after green checks. Activate the **tactical** consumer using the existing protected Identity staging operator flow (unique Vault service proof); verify the real login callback for staging.tactical.shadowops.dpdns.org before Pages writes. Do not reuse a sibling credential.
2. In Infra's protected staging environment, configure **TACTICAL_SOURCE_READ_TOKEN** with read-only Contents and Actions permissions restricted to the private evilsysadmin/tactical-shadowops repository. Do not make the game repo public and never commit or paste the token. Existing OCI/Cloudflare staging credentials are reused.
3. The Tactical delivery workflow runs automatically on Infra delivery changes and every 15 minutes; manual dispatch recovers incomplete first activation. It admits the exact green game main push artifact, creates the dedicated project only if ownership is unambiguous, installs the reviewed Worker and unique proof, confirms Pages aliases deny access, binds only the exact domain/DNS, checks guest denial and exact canonical SHA. Source repository code is never executed in the privileged publisher.
4. Sign in with an existing staging account and exercise actual game load, F5, SSO/logout and denial on a second browser. A green deploy is not authenticated user acceptance. The initial local progress remains device-local; Mongo integration is a separate private origin rollout and must not gate the initial playable staging.

No cloud changes occur on PRs. No actual deployment or provisioned credentials are claimed by this document.
