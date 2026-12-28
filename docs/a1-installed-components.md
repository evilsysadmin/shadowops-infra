# A1 installed component inventory and impact (expand, read-only)

This extends the [runtime reconciler](a1-runtime-reconciler.md) and its
[actual read-only boundary](a1-runtime-observation.md). It is not a second
installer, a new sudo privilege, or authorization to mutate A1.

`config/a1-installed/components.json` inventories literal static root-owned
files referenced by the fourteen legacy `host/install-*` entrypoints. The
manifest groups exact source/destination/mode, fixed root ownership, logical
service or timer consumers and dependencies. Eleven groups and 137 files
are inventoried from reviewed source; they are **expected files**, not an
assertion that they are installed or current. Chronicles API wrapper is the
only pilot-observe target. The remaining groups are inventory-only, including
the dedicated runtime pilot and the existing read-only operator. Generated
manifests, dynamic users/slices, backing disks, packages, credentials,
databases, backups and production paths are explicitly outside this first
manifest. None of the entries authorizes installation, removal, reload or
restart. The fixed standalone wrapper probe remains the source of actual
host evidence for the pilot.

## CI, with no new runner or provider credentials

The existing Infrastructure contracts job compares immutable base and tested
head Git trees and emits bounded `A1_COMPONENT_IMPACT` and
`A1_INSTALL_REQUIRED component=...` lines. It hashes ordinary tracked blobs
rather than the checkout's mutable working files. The initial inventory
compares source bytes that existed before this manifest to avoid pretending
every inventoried component changed. Subsequent metadata or installer changes
require policy review; an unclassified legacy installer fails validation.
Affected services include dependency consumers; unrelated documentation/token
workflow changes do not falsely require the Chronicle wrapper to be installed.

This is **advisory**: source-release queues, existing publisher gates and
main-push recovery remain unchanged. Do not introduce a blanket `paths:`
filter on Chronicles API push. An unrelated Infra change can have superseded
an already-admitted source delivery, so a future selective trigger must
also reconcile unresolved exact release receipts, not only changed paths.

Local/offline reproduction in a checked-out Git repository:

```sh
python3 -B -m unittest discover -s tests -p test_a1_component_manifest.py -v
python3 -B scripts/a1_component_manifest.py --base <base-commit> --head <tested-head-commit>
```

The observation adapter accepts only the existing fixed Chronicle wrapper
verdict bound to the exact expected public source digest. It does not read
host files or trust observation as write authorization. Unknown/missing/unsafe
data never becomes a current result.

## Component transaction rehearsal (disposable only)

The two-file rehearsal extends the runtime release journal's durable intent
and known-predecessor recovery to a file set. Each fixture replacement is
synced, atomically renamed and directory-synced under a private lock. The
journal binds both exact generations and hashes before mutation. Test-only
SIGKILL after the first or second replacement and during rollback proves
recovery restores the entire previously verified set; foreign bytes stop
without any file or journal mutation. A validation failure never retries the
same generation. The fixture accepts only three fixed synthetic byte pairs
under a newly created private temporary directory. It cannot install host
files, execute an updater, change permissions, or authorize a root operation.

```sh
python3 -B -m unittest discover -s tests -p test_a1_component_install_rehearsal.py -v
```

This does not change the pinned existing A1 synthetic runtime pilot. An
actual common installer still needs an independently reviewed signed package,
fixed approved target and a separate owner bootstrap; real host recovery is
not inferred from these local fault tests.

## Next expand stages

1. Reuse the fixed read-only host probe to report actual drift and the exact
   affected wrapper before dispatch; attest the expected manifest digest.
2. Rehearse a small, fixed-operations updater with an allowlisted target,
   root-owned trusted source, signed reviewed package, exclusive existing
   resource lock, durable journal, per-file atomic replacement and full
   prior-set rollback. Separate policy changes/privilege expansion from normal
   updates. No arbitrary commands or general-purpose root Git checkout.
3. Only after an explicit reviewed bootstrap and actual Chronicle staging
   backup/restore and rollback proof, use the common updater on the pilot.
4. Switch game-by-game to the same descriptor and recovery ledger. Retire
   legacy installers only after actual verified use; production is excluded.

## First signed component envelope

The package workflow now builds a canonical, bounded JSON envelope from the
exact tracked Chronicle wrapper in the common manifest. It contains only the
already-public source bytes, exact Infra SHA and payload SHA-256. It cannot
declare install destinations, modes, command arguments, credentials, data,
services, or production. PRs exercise the parser and source selection with
no signing authority. Only the canonical protected main workflow may attest
the envelope, and independently verifies its own exact source provenance
against a local Sigstore bundle.

The seven-day public Actions artifact contains exactly `component.json`
and its public `component.sigstore.jsonl` provenance; no logs, private
backups, host files or configuration. The public artifact policy explicitly
inventories this producer. It is not a live installation receipt.

Next use the envelope with the single stable component control boundary,
a separately reviewed staging-only destination and existing narrow OCI
dispatcher (no arbitrary Git checkout executed as root). The controller must
obtain both package and bundle, verify exact reviewed source/subject and
reconcile only the fixed reviewed target; a valid signature alone does not
grant a new capability or permission to write production. Existing
Chronicles legacy wrapper remains in place until the staging-only path
has been independently verified.

### Credential-free transport

A separate protected-main job downloads the two already-verified public
files from its own run and verifies the attestation again. It publishes only
those two files in a SHA-named Infra release `a1-staging-components-<sha>`.
Repositories and game release trains are untouched. A draft permits a
resumable upload; existing assets must be exact and are never overwritten.
A complete published release is verified and treated as an idempotent no-op.
The tag and signed source SHA must match. This transport carries public Git
source only, not a backup, database, private build or a deployment receipt.
It requires only the ephemeral workflow token, no Cloudflare, OCI or new
static secret. An A1 reader will be able to fetch both files anonymously
and verify their bundle offline against fresh Sigstore trust roots. No
host write is authorized by the transport itself.
