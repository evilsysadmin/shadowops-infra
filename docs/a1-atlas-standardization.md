# A1 Atlas standardization — staging only

Tracking: #837 (declarative onboarding), #589 (live Identity image/custody).
This is an incremental operational contract, not evidence that a migration ran.

## Phase 1: observe the existing Identity binding

On the authorized A1, from a reviewed Infra checkout (do not reset or overwrite
a dirty checkout), run:

    sudo python3 /opt/shadowops-infra/scripts/a1_atlas_binding_inventory.py

The inspector uses only Docker ps/inspect with explicitly selected fields.
It never reads configuration contents, environment variables, credentials,
Vault, Mongo or Atlas. It prints a fixed classification, image digest and
revision label. Unknown paths, stopped/duplicate containers, mutable image
references and writable or ambiguous mounts are blocked. A successful
observation is NOT proof of database connectivity, RBAC, backup, active
consumer flags, or canonical migration. A revision label is not a signature
or supply-chain attestation.

The Atlas base path and per-consumer paths are recognized independently.
A checkpoint (including Bridge Squad) is not automatically wrong or safe to
remove. Never replace the active file with the base file solely because of its
name: previous configs may lack newer consumer flags, roles or credentials.

## Phase 2: private host config doctor (read-only)

From the authorized A1, after reviewing the root-owned checkout, run:

    sudo make -C /opt/shadowops-infra a1-atlas-doctor

This derives allowed audiences from the existing platform contract, observes
the mount, validates the corresponding private host file, and observes the
binding again. The file must have its expected runtime UID, private permissions,
and trusted parent directories. The report lists only registered configured
audiences, the declared staging database and boolean policy results; it never
prints URI, passwords, Mongo usernames, cluster hostname or consumer proofs.
It rejects a local-Mongo binding rather than assuming an Atlas migration.

Host file validation does not establish the running container's exact mounted
bytes (a bind can retain an old inode after a replacement), Mongo connectivity,
effective Atlas grants, live consumer availability, or permission to apply a
migration. The doctor explicitly leaves those flags false. The repeated
observation is a best-effort race check, not an atomic snapshot.

## Phase 3: deterministic canonical binding plan

The staged descriptor `config/identity/a1-atlas-binding.json` proposes the
product-neutral path `/etc/shadowops/identity-staging/atlas-active-service.json`.
Existing deployment operators do **not** admit this new path. This descriptor
is for planning only, with apply explicitly disabled.

From the authorized A1:

    sudo make -C /opt/shadowops-infra a1-atlas-plan

The planner reads the observed config privately, and compares an existing
canonical candidate, if present, with the entire parsed active host config.
No secrets, hashes of secrets, or private diffs are returned. The status is:

- candidate-absent: no target exists; only a future reviewed operator may create it.
- candidate-equivalent: the two parsed files match; not evidence of live readiness.
- candidate-conflict: any difference blocks the plan (nonzero exit).
- canonical-path-observed: the proposed path is mounted; not proof of convergence.

It preserves all observed configured audiences and all other configuration
values, including unrelated or future fields. The registered audience
contract is an allowlist, NOT a desired activation list. No dormant consumer
is activated by planning. The repeated reads are best-effort race checks.
No mutation is available, even when the candidate matches.

## Phase 4: config-only release and rollback contract (offline)

`scripts/identity_staging_atlas_canonical_release.py` reuses the established
Atlas image/config release-pair, Compose validation and exclusive transition
journal. A known Atlas predecessor can transition to the product-neutral
path only with the same digest, source SHA and complete parsed private config.
A local Mongo predecessor, unknown path, change of credential, consumer or
any other value is rejected. External admission must return literal true,
and config equivalence is checked again after admission.

On candidate verification failure, the existing guarded pair attempts to
restore the exact previous image/config identity. A failed rollback leaves
the pending journal intact. Tests use synthetic callbacks; no new privileged
host operator or apply command is exposed here. Future integration must
hold the existing shared staging lock throughout and independently verify
actual mounted content, admitted image, backup, Mongo privileges and
authenticated journeys. No existing deployment path is changed.

### Existing effective-permissions contract

The current Identity service's `verifyDatabaseScopedReadWrite` in
`services/identity/runtime/service.go` queries MongoDB using
`connectionStatus` with `showPrivileges: true`. For database-scoped mode
it checks one authenticated principal, exactly the built-in readWrite role
on the staging Identity database, and no reported privileges on other
databases or cluster-wide resources. Both runtime and inventory use this
same database-wide role in that mode, even though their configured
credentials differ. This is isolation by database, not least privilege by
collection. Do not silently change RBAC during canonicalization; tighter
roles require a separate reviewed migration. Source-level verification of
the existing preflight is not a live Atlas receipt.

## Phase 5: fresh effective grants from the observed host config

On the authorized A1, with the reviewed root-owned checkout:

    sudo make -C /opt/shadowops-infra a1-atlas-grants

Requires PyMongo and DNS support in the existing OCI Python venv; no install
or privilege provisioning is performed. It uses both configured service
principals separately, issuing only MongoDB `connectionStatus` with
`showPrivileges: true`. Each must authenticate as the configured user in
admin, have exactly readWrite on the staging Identity database, and return
no privileges outside that database. No raw replies, URI, usernames or
driver exception details are printed. A failure blocks the audit.

The result verifies the effective grants of credentials from the observed
host file at the time of the fresh connections. It is not a fleet-wide
Atlas user inventory, proof of minimum collection privileges, proof of the
running service's retained credentials, mounted file equality, or migration
admission. No database or container writes, restarts or credential rotation.
The repeated config and binding reads are best-effort race checks.

## Phase 6: one operator workstation evidence request

From an updated, reviewed local Infra checkout on the L14 (as the normal
operator, not sudo):

    make a1-atlas-evidence

Uses the existing Cloudflare Access SSH route and known host key; optional
`OCI_SSH_KEY` stays local. Requires an interactive workstation and existing
noninteractive sudo authorization on A1. No CI, no new permissions.

Resolves current Infra main over Git, then compares it with the root-owned
A1 checkout before invoking the five fixed diagnostics. Reports exact SHAs,
and ahead/behind counts if the expected commit is already available locally
on A1. Dirty, untrusted or mismatched checkout blocks diagnostics; it never
fetches, switches branches, resets, installs dependencies or repairs source.
Update a stale checkout separately after reviewing its state, then retry.

Runs inventory, doctor, mounted-inode audit, grants and plan, recording each result and continuing
after individual diagnostic failures. Uses the existing OCI Python venv for
grants; missing dependencies are a blocker, not an installation request.
The combined output is a sequential observation, not an atomic snapshot,
signed receipt, complete fleet audit or authorization to apply. A failed
step returns nonzero. No runtime, secret, database or production mutation.

## Phase 7: staging persistence registry (offline)

`config/identity/a1-persistence-registry.json` references the canonical
Identity binding contract and its existing custody secret name (not a
credential). Product keys must match the staging Identity audience allowlist.
Each product explicitly declares one of:

- `unclassified`: actual persistence requirement/ownership not yet reviewed.
- `none-requested`: no product database requested by the reviewed descriptor;
  does not prove that no legacy database exists.
- `dedicated-atlas-proposed`: deterministic staging database and separate
  runtime/backup secret names; not permission to provision or adopt resources.

All initial product entries are unclassified. Shared Identity authentication
does not authorize access to Identity's database. The registry rejects
missing/unknown products, extra fields, production scope, reused custody and
database names, and any attempt to enable apply. Provider-specific role and
credential admission is a future separate gate; no roles or users are created.
Products using other persistence providers require a separate reviewed schema
extension rather than pretending they have no persistence.

Run locally without sudo or network:

    python3 -B scripts/a1_atlas_persistence_registry.py

Synthetic tests are included in the existing A1 Atlas CI discovery.
This is a desired-state inventory contract, not live Atlas resource discovery.

## Phase 8: live bind-mount inode check

The evidence request now compares metadata of the host config with the file
visible through the running Identity process's root namespace, using the
fixed local Docker socket and the observed container PID. It compares device,
inode, size, mode, owner/group and modification/change timestamps, then
rechecks the process start identity, container observation and file metadata.
It never opens the private file or prints its contents, hashes or inode IDs.

On the authorized A1, independently:

    sudo python3 -B /opt/shadowops-infra/scripts/a1_atlas_mounted_inode.py

A mismatch blocks this diagnostic, detecting e.g. an old bind after an
atomic replacement of the host config. Unavailable procfs access, missing
or untrusted metadata and observed races fail closed. A same-inode result
does not prove the bytes already parsed into the running process, a stable
atomic snapshot, runtime Mongo permissions, or migration admission.
No process restart, repair or configuration change is attempted.

## Phase 9: explicit creation-only canonical candidate preparation

This is the first opt-in local state change in the canonicalization sequence.
After obtaining and reviewing live evidence, an authorized operator on A1
can run from the exact reviewed root-owned Infra checkout, in a terminal:

    sudo python3 -B /opt/shadowops-infra/scripts/a1_atlas_canonical_prepare.py prepare

Do not run from an unreviewed checkout. Requires the existing staging lock
and existing prepare dependencies. It refuses a pending transition, local
Mongo, unproven active mount, unsafe private file metadata, changed process
identity or a candidate exposed by an existing container bind mount. The
existing creation-only helper publishes the candidate without replacing
any destination and syncs its directory. The old active configuration is
preserved. Existing identical candidates are reused; mismatches block,
and an already mounted canonical path is a no-op, not migration proof.

The command does not create Atlas users, read Vault, rotate credentials,
restart Identity, activate the canonical path, or admit a release. If an
error occurs after creating the candidate, it may remain on disk: inspect
again, never automatically delete or overwrite it. Out-of-band Docker
changes are not serialized by the lock; all authorized operators must
respect it. This is not a full admission or rollback exercise.

## Phase 10: locked canonical activation adapter (not installed)

`scripts/a1_atlas_canonical_operator.py` combines the existing staging lock,
release-pair checkpoint, signed-image admission, recent matching backup and
restore proof, fixed Compose policy, mounted-inode audit and effective grants
audit. It checks both prepared private configs, exact image/source identities,
public release SHA and existing consumer journeys. The existing Compose
adapter accepts the canonical path only in an explicit new mode; old callers
are unchanged. Only the Identity service can be recreated, never its tunnel
or another product. A verified retry on the canonical release is a no-op;
failed candidate verification invokes the existing exact rollback journal.

This adapter intentionally has no privileged CLI or automated workflow.
A future authorized host integration must supply reviewed implementations of
three mandatory checks: current Vault custody of the entire private config,
exact-config preflight using the admitted image, and authenticated journeys
for every configured audience. Do not pass plan flags or arbitrary true-returning
callbacks. The synthetic tests exercise orchestration, not live verification.

**Do not activate yet.** The installed legacy deployment and consumer
activation operators do not support the canonical path as their predecessor.
Before the live transition, provide a reviewed common successor/upgrade path,
install the protected integration and establish real acceptance evidence.
An inode match does not prove the running process's in-memory configuration.
Rollback failures retain the journal and require operator reconciliation.

## Desired contract (future migration, not yet applied)

- Infra owns a versioned per-environment service registry, including optional
  persistence, intended database, scoped principal, Vault locator, and runtime
  binding. No secret values in Git, logs or receipts.
- Shared Identity has one logical active configuration per environment,
  independent of product onboarding. Each consumer owns its audience and
  app-local authorization, not a second Identity Mongo principal.
- Separate active, candidate and rollback configuration generations. Preserve
  exact active digest, revision, config custody and consumer state during any
  transition; never overwrite active secret files in place.
- Reuse the existing Atlas custody, backup, policy and release-pair checks;
  do not create a parallel privileged deployer. A1 production/local Mongo
  policy is outside the scope of this staging work.
- Reconcile only explicit reviewed differences. Unknown or partially observed
  state blocks apply; no silent adoption, credential rotation or deletion.
- Subsequent phase must verify actual database identity and least privilege
  with narrowly scoped read-only evidence, and check existing consumers'
  authenticated journeys before and after the canonical migration.

## Acceptance sequence

1. Obtain the actual read-only staging binding receipt above.
2. Inventory existing Atlas users/roles and database bindings with an
   authorized observer; record only safe identifiers and outcomes, no URIs.
3. Review the desired registry and explicit rollback plan against real state.
4. Implement a deterministic plan using existing operators; exercise synthetic
   duplicate, missing, foreign, stale and already-converged state.
5. Apply only after the existing approval/backup/image/consumer gates pass;
   confirm the exact live release and that re-planning produces no changes.

No database migration, container restart, configuration change or new cloud
resource is authorized or performed by this inspector.
