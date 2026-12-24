# Identity staging lifecycle schema 3 · fixed candidate operator

Status: **offline implementation only**. No installer, sudoers rule, timer,
OCI command, dispatch action, Atlas user, role, root custody access or live
activation is included. The existing schema 2 default backup remains unchanged.

## Candidate paths (fixed, not workflow inputs)

| Item | Location |
| --- | --- |
| Root-private candidate config | `/etc/shadowops/identity-staging/atlas-backup-v3.json` |
| Encrypted candidate backups | `/var/lib/shadowops/identity-staging/atlas-backups-v3/` |
| Exact candidate backup receipt | `/var/lib/shadowops/identity-staging/last-atlas-backup-v3.json` |
| Exact candidate restore receipt | `/var/lib/shadowops/identity-staging/last-atlas-restore-v3.json` |
| Future installed fixed operator | `/usr/local/sbin/shadowops-identity-atlas-backup-v3` |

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
the reviewed source label and observed exact fingerprint; the future protected
dispatcher must establish the mapping from reviewed source to installed bytes.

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

## Remaining activation gate

After compatible review and merge, install the exact reader set via a narrow
reviewed host reader-update operation. Do not copy root backup credentials or
use generic SSH/command dispatch. Extend the existing protected staging
`identity_staging_release.py` action catalog with only fixed versioned
backup/rehearse/verify commands and exact source admission in a separate PR;
no dispatcher wiring is included here. Provision the reviewed v3 role and
candidate custody separately. Then collect a fresh schema 3 encrypted backup,
matching networkless restore and read-only verification receipt. Incorporate
these receipts and continuity of any post-snapshot tombstones/journal into the
existing lifecycle activation admission before setting the runtime opt-in.
A point-in-time restore receipt cannot prove later retirement events survive.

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
