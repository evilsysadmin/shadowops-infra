# Native account lifecycle: staging observatory contract

Status: **offline executor and opt-in browser handler; no live activation**. No mounted mutation route, deployed operator,
workflow dispatch, signer enrollment, role provisioning or production change.

The Identity platform `admin` role is already checked by the protected
observatory. Its inventory Mongo principal is read-only by design; listing
accounts is not authorization to suspend or delete them. The native account
registration always assigns `user`. Legacy aliases are not native accounts.

## State transitions

| Command | Required state | Result | Credential and recovery material |
| --- | --- | --- | --- |
| Suspend | active | admin-suspended | retained, disabled |
| Reactivate | admin-suspended | active | retained |
| Revoke sessions | active | active | retained |
| Retire account (browser step-up) | active or admin-suspended | admin-retired | erased |
| Retire account (offline dual-signed) | admin-suspended | admin-retired | erased |

All commands advance the session version and revoke every Identity browser
session, including reactivation. Retirement additionally advances the
credential version; the UUID, source, alias reservation, original registration
date and user role remain in the tombstone. No cascade to application saves,
profiles, access history or assets. Retired is terminal in this contract. The
existing unique (environment, source, alias_key) index must remain; never reuse
an old UUID or free a name for another user to claim. Hard purge or alias reuse
requires a separate retention/ownership decision and verified application-by-
application data handling; do not describe this retirement as full erasure.

Only exact native staging `user` documents are eligible. Any admin target,
including the actor and the last admin, is blocked. Unknown/missing roles,
legacy principals, production and `credential-staged-disabled` incident
accounts are excluded. This prevents a convenience reactivation from undoing
the existing offline administrative suspension.

## Offline dual-signed alternative

The user-facing observatory displays the selected account's state and
specific consequences, require an explicit action and exact alias confirmation
(no automatic execution), and warn that saved games are not erased. The separate offline dual-signed retirement command
requires a prior confirmed suspension. The UUID, expected alias, current state,
credential and session versions, requesting admin UUID and both of their
versions, action, environment, review/evidence, nonce, action-specific policy
generation and expiry are bound into one domain-separated, dual-signed
approval. A role alone, a GitHub issue alone, a typed alias alone, or a stale
browser list never authorizes mutation. Existing suspension signatures do not
authorize these new actions.

The offline Go preview verifies two independently pinned Ed25519 signatures,
time, exact authoritative account snapshots and allowed transitions. It
returns the before/after state and revocation intent but does not touch Mongo.
The preview is NOT an executable approval, nonce check or proof of a currently
enrolled signer policy. No caller may treat it as permission to write.

## Implementation and remaining gates before enabling writes

1. Preserve independent dual signing for the offline executor and existing
   role and incident workflows. The owner-approved browser step-up policy is
   separately scoped below. Provision independent public trust roots and
   action-specific current policies; the old suspension policy is not valid
   here. Do not copy private keys into the web service/CI. A protected admin
   step-up, anti-CSRF and rate limiting remain necessary for any eventual
   browser request; they are not substitutes for independent approval.
2. The isolated executor implements the following transaction: validate the signed request on every
   transaction retry; CAS the current actor and target rows in one majority snapshot
   transaction with explicit scalar BSON type predicates; check role,
   environment, source, state, credential and session versions; write-fence the actor and current
   signer policy to conflict with concurrent role changes or key rotation;
   update target; delete target sessions; erase credential_hash and
   recovery_digest only on retirement; insert a minimal append-only audit
   event using a unique non-TTL action/nonce constraint. Replay, expiry,
   stale actor/target, commit failures and unexpected state must roll back all
   mutations. No session handles, credential material, raw signatures, or
   private evidence in the audit/dispatch logs.
3. Separately provision a least-privilege staging operator principal (account update-only,
   session remove, token update, policy update-only fence, journal insert and
   listIndexes; no account delete, no app data access, no journal
   update/remove). Mongo collection RBAC cannot limit fields; treat account
   update as sensitive and isolate the executor from public runtime,
   inventory and backup custody. Separate schema and policy maintainers from
   execution. Verify backups, restore and anti-replay for policy/journal and
   tombstones before use.
4. Integration tests on a disposable authenticated TLS replica: all command
   transitions, anti-replay, key retirement, actor role changes, failed
   journal writes, simultaneous login/recovery/refresh, cross-environment and
   legacy isolation, no alias re-registration after retirement and no product
   profile deletion. The Identity app freshness path fences the account and
   source-session versions; consumers that validate JWTs offline may retain a
   previously issued token until expiry. Verify each game's actual revocation
   behavior before promising immediate app logout.
5. Exercise the observatory entry point with ordinary and admin synthetic
   accounts: guest/non-admin denial, explicit confirmation, cancel with no
   writes, stale version conflict, reviewed approval binding, and successful
   read-back after commit. Verify credential/backup-code login fails for
   suspended and retired accounts; only lifecycle-suspended accounts can be
   reactivated. No real account is modified until these gates pass.

Current contracts:
- [Native account enrollment and recovery](../services/identity/issuance/NATIVE-ACCOUNTS.md)
- [Existing role operator and Atlas handoff](identity-staging-role-handoff.md)
- [Read-only inventory](../services/identity/admininventory/README.md)

The offline executor uses a separate `admin_native_lifecycle_policy` and
`admin_native_lifecycle_journal` with the required non-TTL unique compound
index `staging_lifecycle_nonce_unique` (`environment`, `action`, `nonce`).
The action and pinned key fingerprints are matched against the current policy;
no policy or index is created by the executor. It does not need `find` on
accounts and cannot read credential material. An independently provisioned
schema and signer ceremony, authenticated operator-only DB principal and
protected request handoff still gate any live use.

The disposable SCRAM/TLS fixture now runs the executor with exactly these
collection privileges, and checks deny boundaries (account/hash and audit
reads, account deletion, policy enrollment, audit changes/DDL, other signer
policies, session/token creation and unrelated game data). It is isolated to
the test replica and does not provision any live principal. The database
role can update account and policy documents at collection scope, not just
specific fields; that limitation remains an independent trust boundary.

## Owner-approved ordinary account authority

The staging owner selected single current platform admin plus password step-up for
ordinary native users only. The offline dual-signed executor is unchanged for
its own policy, and role enrollment and incident suspension retain their separate
existing governance. The new browser handler is opt-in and not mounted by any
runtime. Direct retirement of an active ordinary account is allowed only in
this browser policy: the same majority transaction revokes all target
sessions/tokens and erases credentials, so no separate suspension is needed. A
suspended ordinary account can also be retired; an incident-disabled account
or any administrator cannot. Prepare inspects the exact target and generates a one-minute per-process
HMAC challenge bound to the current session, immutable actor/target, action and
versions. Execute requires the exact alias and current admin password, fences
both accounts and the exact still-live session, revokes target sessions/tokens
and journals the nonce in the same majority transaction. No password, credential
hash, recovery code, raw session or challenge is in the audit.

The existing runtime issuer verifies reauthentication; the inventory principal
is not reused. The new operator requires only update on pending_accounts,
update/remove on sessions, update on staging_cka_tokens, and insert/listIndexes
on admin_native_stepup_journal. Its separate schema owner must provision the
non-TTL unique environment/action/nonce index staging_native_stepup_nonce_unique.
No runtime credential, role, collection, index or route has been provisioned.
The handler shares the existing browser KDF and socket-peer limiter, mandates
exact staging HTTPS Origin and JSON POST, and does not enable CORS. Separate
backup/restore anti-replay review, admission, live privilege verification and
operator config must precede activation. An HMAC key is process-local; restart or
routing to another instance rejects the old challenge rather than accepting stale
approval. Retire preserves the alias and UUID and never cascades to game saves.

## Explicit runtime opt-in (stacked implementation; no live activation)

The runtime understands two private staging configuration fields:
`admin_lifecycle_mongo_uri` (third distinct TLS Mongo identity on the same
cluster, no broad database role) and `admin_lifecycle_enabled` (default false).
The URI alone does not connect a writer or mount management endpoints. The
operator preflight can verify this staged URI before enabling it. Setting the
flag without all prerequisites is rejected. Any `database-scoped` runtime or
inventory mode rejects the lifecycle configuration: a broad readWrite role
could tamper with the journal. Both existing runtime and inventory must pass
exact collection privilege verification.

The writer must have precisely the four collection privileges above, no find
or DDL, and a pre-existing, unique, permanent `staging_native_stepup_nonce_unique`
index checked without writes. Startup and readiness check the verified primary,
exact privileges, and journal. Both management paths remain 404 unless
explicitly enabled and the independent writer is initialized. The config must
not be enabled before the backup/restore expansion includes tombstones and the
step-up journal, the role/custody and schema maintenance workflows are reviewed,
and an exact staged image plus operational admission and rollback are proved.
No host configuration or credentials are provisioned by this change.
