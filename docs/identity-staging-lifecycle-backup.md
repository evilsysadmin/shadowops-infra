# Staging account lifecycle · backup compatibility (candidate)

This is an offline expand-and-contract step for the staging-only account administration feature. It neither activates an administrator nor changes a running backup, database role, host or restore operator.

## Expand

* Schema 1 and 2 snapshots continue to decrypt and restore into quarantine. A retired native account remains `admin-retired`; its opaque UUID and reserved alias survive, not its credentials, sessions or recovery material. All other accounts return to `restore-review`, with role stripped and version fences incremented.
* Schema 3 adds the dedicated `admin_native_stepup_journal` to the same authenticated, bounded snapshot. Strict validation requires unique nonces, exact staging event fields, valid actor/target subjects, valid transition, positive versions and timestamps. Retirement events must agree with the corresponding disabled terminal account and advanced fences. It carries no password, credential hash, session handle or signing material in the journal.
* Export remains schema 2 unless explicitly selected using `include_lifecycle=True`. A lifecycle-enabled restore must use `require_lifecycle=True`; older snapshot envelopes are refused. The schema 3 restore checks that the journal and other destination collections are empty and inserts only quarantine-safe records in a transaction. The new journal must have its separately provisioned unique non-TTL index before any subsequent management operation.

## Required before activation

Update and test installed backup/restore readers via the existing root-owned reviewed host path. Use separately scoped backup/read and restore principals for the journal, never the web runtime or the account mutation principal. Check both snapshots and operator permissions on a disposable TLS replica; generate a fresh authenticated schema 3 backup and prove a complete isolated restore returning retired accounts as tombstones and the same journal before enabling the mutation route.

Backups are point-in-time. A snapshot taken before a retirement cannot establish that later retirements have been retained. Preserve subsequent immutable lifecycle receipts/journal independently and verify retirement continuity before selecting any older restore point. If continuity cannot be proven, restored accounts remain quarantined and **no account reactivation or management cutover is authorized**. Do not silently use older schema 2 backups after lifecycle activation or merge them into a live database. No real backup execution or restore is authorized by this document.

The host and backup operator still need an explicit versioned migration to opt in to schema 3, preflight and independent restore evidence. This change only supplies the compatibility primitive and synthetic tests; the existing default backup/restore behavior does not opt in.

## Versioned role plans and isolated rehearsal

Run `python3 scripts/identity_staging_atlas_roles.py --lifecycle-v3` to print
four exact **review-only** Atlas payloads: staging lifecycle writer (accounts
UPDATE; sessions UPDATE/REMOVE; app tokens UPDATE; step-up journal INSERT and
LIST_INDEXES), staging lifecycle schema owner (journal CREATE_INDEX and
LIST_INDEXES), backup_v3 (FIND on all six snapshot collections), and restore_v3
(FIND on all six, INSERT only on accounts and the three audit/history/journal
collections). Existing default role payloads and the three-principal Atlas
role manager remain unchanged. The versioned roles have no inherited/broad
privileges. Provisioning each role and its separately scoped user is a later
reviewed operation; no API, secret or role mutation occurs here.

The offline networkless restore rehearsal accepts schema 3 only when explicitly
called with `require_lifecycle=True`. Its default remains schema 2. A real
disposable TLS replica fixture uses the versioned payloads, prepares the unique
journal index with the schema identity, commits a synthetic writer transaction,
exports the same snapshot with the new read-only backup identity, and restores
with the separate v3 restore principal. It tests denial of a v2 export/restore,
backup writes, journal deletion, and nonempty restore destinations. The actual
Go password-step-up authority and its writer isolation are independently tested
in the Identity service TLS gate. No production or real account participates.

### Operational expand/contract (not performed)

* Install the reviewed reader revision first via the fixed host installer path
  `host/install-identity-staging.sh`: `/usr/local/sbin/shadowops-identity-atlas-backup`
  and `/usr/local/lib/shadowops/identity_staging_backup.py`,
  `identity_staging_atlas_backup.py`, `identity_staging_atlas_restore.py`, and
  `identity_staging_atlas_admission.py`. Do not switch a timer or mutate the live
  private config. The existing signed staging dispatcher may be extended with a
  separately reviewed fixed reader-update action, never an arbitrary shell.
* The current root-private `/etc/shadowops/identity-staging/atlas-backup.json`
  does not accept a schema selector. Add a versioned opt-in to a candidate copy
  only; default schema 2 and last known good timer/config remain available
  while lifecycle is disabled. Install schema 3 readers before producing any
  schema 3 backup. Version the role/custody and schema operations separately;
  the existing `atlas-roles-plan/apply` only knows the old runtime, inventory
  and backup roles and must not silently broaden them.
* Use a dedicated schema owner for the pre-existing lifecycle journal index and
  apply exact writer/backup_v3/restore_v3 roles only via an explicitly reviewed
  principal/custody workflow. No SSH or copied root credentials are needed by
  the design: extend the existing protected `identity-staging-operations.yml`
  fixed dispatcher for opt-in export/rehearsal, with matching role preflight,
  exact revision and authenticated private config; do not activate generic
  execution or reuse inventory credentials. Keep all values out of logs/inputs.
* The configured Atlas backup/restore receipt paths under
  `/var/lib/shadowops/identity-staging` (`last-atlas-backup.json` and
  `last-atlas-restore.json`) must be version-aware: verify a fresh authenticated
  schema 3 snapshot, cluster/source binding, matching encrypted digest, exact
  quarantined restore and independent immutable post-snapshot journal
  continuity before activating lifecycle. A schema 2 receipt is never sufficient
  once lifecycle is enabled. The installed default `atlas-backup` and
  `atlas-restore-rehearsal` actions are still schema 2 until that separate
  reviewed rollout. Disabling lifecycle and reverting config/image must preserve
  all tombstones and journal; do not downgrade history or reactivate users.
