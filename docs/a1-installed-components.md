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

The inventory remains **advisory**: it cannot authorize a host write.
The Chronicles API pilot now also consumes this impact report in a cheap
protected-main push plan. It retains **every** main push (no blanket
`paths:` filter); the original candidate selector still observes exact source
CI and an existing live release receipt first. Only both a successful
no-candidate observation and complete unaffected-service comparison skip
the full contracts/admission jobs. A pending release, service dependency,
reviewed PR path, changed manifest/inventory, missing comparison history,
unsupported pattern or inconclusive observation takes the existing full path.
That path repeats candidate selection and all exact existing admission,
serialization and live receipt checks. PR and manual (including production)
contracts are unchanged. The planner uses no environment secrets or host
access. Future adopters must declare their own service and reviewed path
coverage, reuse their existing receipt gate, and prove a real no-op as well
as recovery of a previously interrupted candidate before retiring old paths.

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

### Common pull reconciler (owner bootstrap only)

The same public protocol is consumed by one bounded component control
service and timer, not a workflow-provided root shell or a new installer per
game. The initial allowlist admits one component. It fetches the exact
protected-main desired bytes anonymously, selects a signed public package
with matching bytes (unrelated main commits do not invalidate it), verifies
the Sigstore bundle and canonical repository/owner identity, then stores
an immutable content-addressed slot. The single atomic pointer is the
commit point. A crash before it changes leaves the prior generation in
service; a crash afterward observes the committed generation. Unknown
bytes, invalid signature, drift or changed desired bytes fail closed.
Rollback can select only the verified immediate predecessor and holds
the failed generation against replay. This rollback primitive is not yet
a live game rollback authorization.

The reviewed owner bootstrap installs this fixed common receiver and one
hardened systemd timer. It also installs one stable, narrowly parsed staging-only publication
entry for the existing OCI user, without arbitrary execution. The timer
writes only two dedicated state directories, publishes bounded nonsecret
status metadata for unprivileged observation, and never starts/restarts a
game. The publication entry is not called by the timer; it verifies the
exact current signed slot, reconciles it on demand if the timer has not
yet converged, and forces the original wrapper's staging target. A missing
or invalid package stops before game code runs.
The legacy shared Chronicles wrapper (including production) remains
unchanged. The next controlled publishing integration must preserve the
existing source/image admission, backup, health and rollback gates. A new component or runtime
capability still needs reviewed policy admission; routine updates do not.

The main-only CI proof uses the actual public release/signature without
credentials and a disposable nonroot store; it is not evidence that the
timer, component or game has been activated on A1.

### Connect the existing staging publisher

Chronicles' current OCI command selects the common staging entry only when
the owner-installed executable exists and its root ownership, safe mode
and exact reviewed entry hash match. It passes only the fixed component
selector, expected public component hash, existing admitted immutable image
digest and existing Vault identifier. The entry reconciles exact signed
component data on demand under its private lock, then invokes the original
staging-only wrapper (including the active authenticated backup gate).
There is exactly one sudo per delivery. An absent new entry retains the
old path during expand; a present but outdated/unsafe entry fails early
and never downgrades to legacy. The production command is byte identical.
Neither this route nor a green check proves a live A1 install or a successful
game deployment.
