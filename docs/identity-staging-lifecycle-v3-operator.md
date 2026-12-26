# Identity staging lifecycle schema 3 · fixed candidate operator

Status: **reviewed candidate evidence path only; not installed or enabled**.
The opt-in bootstrap and owner dispatcher below do not provision Atlas roles,
read legacy backup custody, change a timer, deploy Identity or activate account
management. The existing schema 2 default backup remains unchanged.

## Candidate paths (fixed, not workflow inputs)

| Item | Location |
| --- | --- |
| Root-private candidate config | `/etc/shadowops/identity-staging/atlas-backup-v3.json` |
| Encrypted candidate backups | `/var/lib/shadowops/identity-staging/atlas-backups-v3/` |
| Exact candidate backup receipt | `/var/lib/shadowops/identity-staging/last-atlas-backup-v3.json` |
| Exact candidate restore receipt | `/var/lib/shadowops/identity-staging/last-atlas-restore-v3.json` |
| Opt-in installed fixed operator | `/usr/local/sbin/shadowops-identity-atlas-backup-v3` |

The distinct candidate config must be mode 0600 or stricter, root-owned,
regular, singly linked, with trusted non-writable parents. It contains the
existing backup connection fields `environment=staging`, `host`, `username`,
`password`, `backup_key`, plus the explicit integer `snapshot_schema=3`,
`reader_sha` (exact reviewed source) and `readers_sha256` (expected installed
reader fingerprint). No values belong in chat, issues, workflow inputs or
logs. A missing or malformed candidate does not opt in.

The four versioned roles from the separate offline plan remain unprovisioned.
Use the distinct read-only backup_v3 principal, never runtime, inventory,
writer or root custody. The source admission for this candidate must verify the
exact reviewed revision independently: a text SHA in config is not provenance.

## Reader fingerprint

The pure `readers_digest` helper hashes sorted canonical source-path labels
with each file's SHA-256 digest and a domain separator. Compute expected bytes
from the exact reviewed checkout, using the labels in the fixed operator's
READERS map. The operator reads only the corresponding installed root-owned,
non-group/world-writable regular files (no symlinks), refusing altered readers.
The map includes the wrapper, candidate module, existing snapshot transport,
snapshot validator, networkless rehearsal and common lock. Receipts bind both
the reviewed source label and observed exact fingerprint; the protected
dispatcher establishes the mapping from reviewed source to installed bytes.

## Fixed operations

* `backup`: explicit candidate-only capture, always schema 3, credentials
  only on stdin to a temporary isolated network container, encrypted snapshot
  under a unique immutable name; writes candidate receipt version 2 with
  schema 3, exact cluster hash, digest, length, filename, reader identity and
  UTC creation time. No schema 2 file or receipt is touched.
* `rehearse`: verify the exact current authenticated schema 3 candidate,
  rehearse the quarantined restore in a networkless disposable database with
  explicit schema 3 selection, recheck the backup has not changed, then write
  only the candidate restore receipt matching its digest, filename, reader
  identity, cluster and time. No live restore happens.
* `verify`: read-only, takes only an existing secure shared lock, validates
  both exact candidate receipts (including fresh UTC timestamps, exact field
  sets and matching source/reader/cluster/schema/digest), reads the named
  bounded encrypted file without symlinks or hardlinks, authenticates the
  actual schema 3 snapshot, and checks matching restore evidence. It does not
  create locks/directories, repair indexes, capture or rehearse. A pending
  deploy transition blocks all three operations.

Backup and rehearsal share the existing exclusive Atlas deployment lock. The
operator returns fixed markers and backup digests only; never raw errors,
connection strings, record contents or credentials.

* `refresh`: the candidate-only backup, networkless rehearsal and exact
  verification in one exclusive lock, with the same digest at every stage.
  This is the only delegated write operation (encrypted candidate files and
  candidate receipts only); it cannot write any live account or runtime config.
* `readers`: root-only bootstrap fingerprint, without loading config, state,
  credentials or the lock. Not delegated to the OCI operator.

## Create-only versioned role definitions from Infra

The existing protected staging role-plan workflow still supports read-only
`identity-lifecycle-role-plan <infra-sha>`. Once the owner has configured
the existing staging Atlas project ID and scoped administration credential,
run that observation first. It must confirm all three legacy principals retain either their exact
collection-scoped roles or their recognized database-scoped staging roles.
The latter is an intentionally supported predecessor: use expand and
contract, create new definitions and separate candidate principals before
changing active service configuration. The three collection-scoped and
four versioned definitions must be missing or exact. A conflict or unknown
assignment blocks preparation rather than silently changing privileges.

A distinct owner request can then prepare only these seven role definitions:

```text
/shadowops staging identity-lifecycle-role-prepare <current-infra-sha>
```

The same protected staging workflow and concurrency group independently
verify the immutable owner comment, exact main, fixed confirmation and
project/cluster binding. Before each POST it rechecks the full role plan,
including the private exact old principal paths, assignments and scopes,
and owner admission. It creates only missing fixed roles, never PATCHes,
deletes or assigns one, and reads back the exact definitions. A fresh
explicit request reconciles a partially completed preparation without
repeating a successful creation. An ambiguous response stops and reports
unverified writes, not success. No URI, username, credential or API error
is logged. The current database-scoped runtime remains untouched. This does **not** create database principals or the journal index,
enable the lifecycle endpoint, install a host operator or change accounts.

## One-time owner bootstrap (after review and merge)

1. Review the exact staging-only Atlas role plan with
   `python3 scripts/identity_staging_atlas_roles.py --lifecycle-v3`.
   Create the separate **backup_v3** Atlas database user with only its named
   versioned role. Do not reuse the existing backup, application, inventory
   or root credentials. The journal index must already exist on
   `shadowops_identity_staging.admin_native_stepup_journal` before capture.
   A separately authorized schema maintainer, authenticated interactively
   using only the schema role from the plan, creates
   `{environment:1,action:1,nonce:1}` with
   `{name:"staging_native_stepup_nonce_unique",unique:true}`.
   Inspect indexes and reject any TTL, sparse or partial journal indexes;
   no repair/drop is delegated. Keep writer and restore_v3 unassigned until
   separately needed; do not activate the writer just to obtain evidence.
2. On the existing trusted A1 operator path, update the root-owned checkout to
   the reviewed, merged SHA on origin/main (never execute a PR branch or
   the installer through OCI Run Command).
   The candidate installer checks the exact clean tracked revision and
   ancestry, trusted parents and all reviewed source bytes:

   ```bash
   sudo bash /opt/shadowops-infra/host/install-identity-staging-lifecycle-v3.sh <reviewed-main-sha>
   ```

   If `LIFECYCLE_V3_COMMON_READERS_MISMATCH` appears, refresh the shared
   readers via the **existing approved common Identity staging installer**
   at the same reviewed revision first, then retry the candidate-only
   installation. The v3 installer itself never writes the common readers,
   current config or timers. It installs just the two new v3 reader files
   and separate sudoers policy with exact `refresh` and `verify` arguments.
   Capture only the nonsecret printed `reader_sha` and `readers_sha256`.
3. Supply the distinct backup_v3 host/username/password and a **new separately
   protected backup encryption key**, never the legacy root custody, using
   the already authorized private root configuration/custody channel. Create
   the candidate JSON (exact fields described above) at the fixed 0600
   path. Supply the printed reader SHA/fingerprint. Preserve an independently
   recoverable copy of the new backup key in approved private custody.
   Never send passwords, URI or key in issues, workflows, logs or chat.
   The bootstrap does not create, copy or alter any credential.
4. Only when that setup is reviewed, set the **staging environment** variable
   `SHADOWOPS_STAGING_LIFECYCLE_V3_CANDIDATE_ENABLED=true`. No new Git or
   OCI token is required. This opt-in permits candidate evidence only; it is
   unrelated to the runtime's default-off account-management feature flag.

## Repeatable candidate evidence, without SSH

Post one exact owner request on the configured staging control issue, using
current Infra main SHA and the recorded reviewed reader SHA:

```text
/shadowops staging identity-lifecycle-v3-refresh <current-infra-sha> <installed-reader-sha>
```

The existing owner dispatcher checks the original immutable comment, main
and issue. A dedicated protected staging child independently rechecks it,
the precise opt-in, current main and review ancestry. Reader labels and
bytes must match the reviewed bootstrap revision at current main; the
fixed OCI host command independently validates installed file ownership,
modes and SHA-256 before invoking the exact root operator once on the adopted
host. Ambiguous failures require inspection, never a repeated POST. A
successful receipt is
`STAGING_DISPATCH_LIFECYCLE_V3_VERIFIED request_id=… infra_sha=… reader_sha=… mode=refresh backup_sha256=…`.
After unrelated main advances, the reader SHA remains valid only if all
reader bytes still match. If readers changed, re-bootstrap and refresh
candidate custody's nonsecret fingerprint before collecting new evidence.

For read-only evidence (no new capture, no rehearsal or lock creation):

```text
/shadowops staging identity-lifecycle-v3-verify <current-infra-sha> <installed-reader-sha>
```

The child binds the receipt to that exact operation and source. Both operations
are restricted to staging; no arbitrary commands, paths or secret inputs are
accepted. Disable the candidate environment variable to close the dispatch
path; revocation of the two exact local sudo commands is an explicit root
operator task, not a workflow action.

## Remaining activation gate

Candidate proof does not authorize account mutation. Verify the actual
ordinary-account administrator's native role independently before enabling
the route. The separate scoped writer's custody, current runtime privilege
mode, exact image, permanent journal index, backup continuity and rollback
remain activation prerequisites. Incorporate the receipts and continuity
of any post-snapshot tombstones/journal into the lifecycle activation
admission before setting runtime opt-in. A point-in-time restore receipt
cannot prove later retirement events survive.

Only after independent role/preflight, exact image, v3 admission and rollback
proof are verified may the operator request enabling ordinary-account
administration. Rollback disables the route and removes new runtime config
fields before an older image; never discard tombstones/journal, do not
downgrade history to schema 2 or reactivate users. The legacy timer/config can
remain until a separately reviewed cutover, but schema 2 cannot certify a
lifecycle-enabled restore.

Atlas schema 3 export and restore scripts now also preflight the authenticated
effective database privileges immediately after authentication: exactly one
versioned role in `admin`, expected authenticated user, the six collection
resources and exact FIND or FIND/INSERT actions, no wildcard or extra privilege.
A matching role name alone is insufficient. The disposable TLS fixture verifies
rejection of a built-in broad user, the old v2 roles, an extra wildcard on the
expected backup role and an extra update on the expected restore role. Restore
still targets an empty disposable fixture only in these tests. Schema 2 and
local networkless root rehearsal paths retain their existing auth contracts.

## Read-only Atlas role preflight before owner bootstrap

The owner dispatcher accepts one fixed operation:

```text
/shadowops staging identity-lifecycle-role-plan <current-infra-sha>
```

It uses the already configured staging Atlas project and the three existing
staging runtime/inventory/backup URI secrets and API key, if present. The
workflow revalidates the original owner comment and exact main before and
after GET-only inspection. It does not create, change or remove roles,
database users or accounts; it does not read account documents. The report
contains only finite assignment classifications and the four versioned
role definition states (missing, exact, conflict). Missing configuration
or denied/inconsistent API results block the observation. API role metadata
is not a proof of effective runtime privileges, journal indexes, backup or
deployment suitability; those still require the existing guarded checks.
No secret value or username is printed. The legacy manager and current
staging runtime remain unchanged.

### Create-only candidate principals and independent encrypted custody

After all seven role definitions have exact live readback and the existing
three principals remain unchanged, an explicit protected owner request
`/shadowops staging identity-lifecycle-role-principals <current-infra-sha>`
can create four separate candidate users: collection-scoped runtime,
collection-scoped inventory, read-only backup_v3, and journal schema maintainer.
Each gets only its named role and scope restricted to the exact established
Atlas cluster. Writer and restore_v3 remain unassigned.

Names contain a new random candidate suffix. Four independent passwords and
a separate 256-bit backup key are generated in memory and stored **before
any Atlas user POST** in a fixed new OCI Vault secret
`identity-staging-lifecycle-v3-candidate` in the adopted Frankfurt staging
Vault/key, with exact metadata. No active custody or existing secret is
replaced. The protected job uses the same existing staging OCI credentials
and Atlas API grant. No generated value or raw identifier appears in the
receipt. It rechecks exact predecessor users, role definitions, cluster
binding, protected main and candidate custody before each creation.

Replays use only the persisted candidate credentials and exact tagged,
cluster-scoped principal inventory. Conflicts stop; no password reset,
existing user PATCH, deletion, or blind retry is available. If a create
response is ambiguous, inspect the candidate metadata with a fresh request;
API readback proves role/scope metadata only, not the password or effective
Mongo privileges. The actual candidate must authenticate at the trusted A1
and pass separate preflight and v3 backup/recovery. The schema maintainer
has no runtime/admin writer grant. This step does not modify the live
Identity service, journal documents, timers or production.
Reference: [Atlas Create Database User API](https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2/2024-05-30/operation/operation-creategroupdatabaseuser).

### Derive and verify the host candidate from private Vault custody

The candidate bootstrap now also installs the pure candidate-bundle reader,
the fixed host schema/preflight adapter and a root-only
`shadowops-identity-atlas-lifecycle-prepare` entrypoint. The installer remains
installation-only: it does not fetch any credential, create an index,
generate config, start a service or change timers. The trusted common installed
readers must first match the exact reviewed checkout; do not install code
through OCI Run Command.

Under the common exclusive deploy lock, the candidate entrypoint verifies
the installed root policy, exact reader fingerprint, current healthy
registered Identity mount and signed immutable image. It reads only the new
candidate Vault secret using the existing root-private Frankfurt locator and
instance principal, never the legacy backup secret or local root credential.
The currently active registered configuration must use the same staged
cluster and existing database-scoped predecessor. All consumers, signing
identity, registration invite and other non-database fields are preserved.

It creates only the separate private `atlas-lifecycle-v3-service.json` and
`atlas-backup-v3.json` candidates without overwriting an existing different
file or exposing one in an active container. Collection-scoped runtime and
inventory preflight runs against the currently signed Identity image in the
existing disposable isolated network contract. The schema maintainer
authenticates independently; exact effective privileges must be solely
`createIndex` and `listIndexes` for the one journal collection. It creates or
verifies the permanent unique `{environment:1,action:1,nonce:1}` index, refuses
TTL, sparse/partial, hidden or incompatible indexes, and never drops or
repairs one. Credentials are sent to the pinned mongosh image on stdin;
temporary egress is cleaned up. The currently running service is unchanged.

The installed command is exactly `prepare`, with no caller SHA, path, Vault
identifier or shell arguments. The reader revision comes from the trusted
installed checkout. A separate exact owner request through the existing
protected lifecycle v3 evidence workflow can invoke only that command:

```text
/shadowops staging identity-lifecycle-v3-prepare <current-infra-sha> <installed-reader-sha>
```

It requires the same explicit staging candidate opt-in, exact source
ancestry and installed byte hashes as refresh/verify. Its receipt pins the
observed signed Identity source and digest, not a backup digest. After
prepare succeeds, use the existing `identity-lifecycle-v3-refresh` command
for the real authenticated v3 backup and isolated restore rehearsal. No live
activation or writer assignment is authorized.


### One-time already-adopted A1 bootstrap

On the reviewed root checkout at exact protected main, run the single batch
installer `sudo bash host/install-shadowops-staging-operators.sh <reviewed-main-sha>`
from the trusted operator session. It independently checks current protected
main and the exact installed source bytes, refreshes the common Identity code
and sudo policy in readers-only mode, then installs the v3 candidate operators.
The readers-only path reuses the already installed pinned OCI SDK and gh; it
does not install packages, replace Compose files, enable or reload backup
timers, read credentials, create a schema, restart Identity or deploy a game.
A later explicit protected workflow performs the preparation and verification.

### Reader maintenance and backup diagnostics

The snapshot data allowlist includes the registered `blackprotocol` and
`universe-portal` staging audiences, without extending legacy issuance or
accepting unregistered history. Both schemas 2 and 3 preserve that history.

A reviewed reader update requires the same owner bootstrap and candidate
`prepare` before `refresh`. The prepare operation derives the exact existing Vault
bundle again. It may atomically rebind only the candidate backup's
`reader_sha` and `readers_sha256` after proving the old fingerprint from
the exact ancestor Git objects. All private material must compare equal;
mounted or unsafe files, changed credentials, unrelated reader ancestry and
old evidence are rejected. The old encrypted snapshots are retained. The
new fingerprint requires a fresh backup and isolated restore receipt.

After the durable lifecycle exposure marker, the same owner-dispatched
`prepare` command may repair the **existing** backup reader binding only.
It requires the healthy signed active scoped staging release, the exact
runtime and inventory credentials from its original candidate Vault bundle,
a distinct scoped writer on the same host, the exact active backup timer,
a pre-existing private backup config and the common exclusive lock with no
pending transition. It refuses to create a missing backup, rotate any
credential or key, prepare a service candidate, create an index, change a
timer or restart Identity. The exact predecessor reader fingerprint and
unchanged private fields are checked before the atomic metadata-only CAS.
The receipt `STAGING_DISPATCH_LIFECYCLE_ACTIVE_BACKUP_READER` reports
`status=rebound` or `status=current`; neither proves new restore evidence.
Use the existing owner-dispatched `refresh`, then `verify`, on the same
reviewed installed reader before attempting an image-only upgrade. Existing
encrypted history is retained, no fallback to schema 2 is allowed, and a
failed refresh remains a blocker. No new token or sudo command is added.

A blocked root backup reports only fixed phase/reason categories (for
example, `backup/application-history`, `backup/atlas-transport`,
`restore/restore-command`, or `verify/restore-evidence`). The dispatcher
accepts only these enumerated diagnostics, never raw Mongo output or record
contents. A failed refresh or verify is not activation evidence.

### Dedicated writer custody after real backup evidence

Only after a successful owner-issued `identity-lifecycle-v3-refresh`
request may the separate writer preparation run:

```text
/shadowops staging identity-lifecycle-role-writer <current-infra-sha> <installed-reader-sha> <refresh-run-id> <backup-sha256>
```

The newly protected workflow requires the same candidate opt-in. It
independently admits the original unedited owner comment, protected-main
workflow path and bot actors, successful first-attempt contracts and
evidence jobs, exact reader revision, and the single immutable, digested
backup/restore receipt artifact less than 24 hours old. The writer admits
artifact metadata before downloading it with the GitHub Actions artifact
interface, then verifies a bounded exact receipt file. Logs are diagnostic
only; no cross-run log scraping or new token is required. Current role definitions
and old/candidate principals are re-observed before each mutation.

The writer gets a new random SCRAM principal scoped only to the same
verified Atlas cluster and fixed lifecycle writer role. Its independent
create-only Vault bundle is bound to the exact candidate custody hash;
no existing user, role, candidate credential, or backup key is replaced.
A retry only adopts the exact private bundle and matching Atlas metadata.
The receipt does not authorize activation; actual authentication,
effective privilege verification, and the reviewed rollback-safe runtime
transition remain separate.


### Two-phase activation contract (no host authority)

The pure activation policy separates the collection-scoped runtime cutover
from exposing management routes. The first fixed config mounts the exact
new runtime, inventory, and writer credentials while the lifecycle flag
remains false; the signed image's preflight verifies all three effective
principals and the journal without modifying accounts. It may roll back to
the prior known registered release before any lifecycle exposure.

The second fixed config changes only the lifecycle flag. It requires a
fresh matching authenticated v3 backup/restore **captured after the scope
receipt**, and a verified active v3 backup schedule. Immediately before
exposing routes, the root adapter persists a one-way marker. Any subsequent activation rollback
returns only to the scoped writer-disabled config; the marker forbids
returning to the database-wide predecessor. Consumers, signing, origins,
and the signed image stay byte-identical across both phases.

The owner installs the reviewed operator once; each transition then needs
an exact protected owner-dispatch request and its independent host checks.
No actual account mutation is part of the activation procedure.


### Durable exposure fence and scheduled schema 3 evidence

Provisioning the v3 operator only installs the reviewed service/timer unit
files, without starting either. The activation adapter must prove
a fresh restore first and then validate the exact running timer which
captures and rehearses every twelve hours (03:50 and 15:50 UTC plus up to
five minutes jitter). Its backup/read principal, private candidate folder
and common lock are unchanged.

The exposure fence is a root-only, exact mode-0600 create-only marker
under the existing private state directory. A malformed or symlinked
marker blocks admission. Once present it permanently refuses legacy
schema 1/2 backup, rehearsal and restore paths, even when an old receipt
is otherwise valid. Existing encrypted snapshots and receipts are
retained untouched. The schema 3 operator remains eligible. There is no
operator command to clear the fence.

### Compatibility with subsequent registered deliveries

The registered reader inventory admits only the two exact lifecycle
mounts, never an arbitrary path. New consumer registrations and same-mount
image upgrades retain the current runtime/inventory/writer connection
and lifecycle flag byte-for-byte; the generic service Vault cannot
introduce or replace the writer. A scoped writer-bearing transition in
progress blocks generic delivery until lifecycle reconciliation completes.

After the exposure fence, registered delivery requires the active
scoped enabled config, a recent authenticated schema 3 restore matching
the host and installed reader fingerprint, and an enabled/active v3
timer with exact root-reviewed service/timer unit bytes and no drop-ins.
It never falls back to schema 2 or automatically renews legacy evidence.

### Fixed host cutover sequence

Install the single common staging operator bootstrap from exact reviewed
main (owner-only), then use the existing protected owner dispatcher with
`identity-lifecycle-v3-<mode> INFRA_SHA READER_SHA`. The same candidate
opt-in and original immutable owner comment are required. No command takes
a Vault ID, database name, arbitrary path, shell or account identifier.

1. `prepare` binds the existing private candidate backup to the exact
   installed reader; `refresh` captures and restores schema 3 in quarantine.
2. `stage-writer` independently reads the fixed candidate and writer Vault
   bundles, checks their exact binding and signed live image, stages two
   create-only mode-0400 configs, and preflights both. It records a private
   immutable release/config-hash plan. No runtime change or timer change.
3. `scope` permits only that exact predecessor-to-scoped transition, checks
   unchanged callbacks and anonymous management denial, and records the
   root-private scope timestamp. Replay never restarts an already verified
   scoped runtime. A failure rolls back only to the exact old release and
   preserves a pending checkpoint if the rollback cannot be proved.
4. `refresh` must produce a new restore receipt after the scope timestamp.
5. `enable` verifies that receipt, enables and verifies the reviewed v3
   backup timer, then disables only the two reviewed legacy staging backup
   timers. It sets the durable one-way marker before exposing the writer,
   and verifies the same signed release, unchanged callbacks and anonymous
   management requests returning 401. Rollback is only to the scoped
   writer-disabled configuration. The marker is never removed.

An ambiguous or stale receipt, unexpected runtime, missing proof, changed
custody, pending transition, or mismatched private config blocks. Inspect
the fixed redacted phase before retrying. Do not remove a pending
checkpoint or clear the exposure marker. No account is created, retired,
or modified by the host probes; the anonymous requests carry no target or
credentials. The admin can independently verify the UI after the final
successful receipt. Production is unchanged.
