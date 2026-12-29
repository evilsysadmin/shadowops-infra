# Registered A1 privileged policy maintenance (proposal, HOLD)

Do not merge or deploy this candidate before an authorized, reviewed maintenance transition.
This is the narrow exception to normal staging releases, which remain noninteractive through
GitHub. This proposal is not an installed updater or a permission grant.

## Why maintenance is necessary

The actual installed registered release wrapper verifies the owner-installed source manifest and
its complete file closure. Its existing sudo rule admits fixed release operations, not writes
to its own library. The OCI agent runs the fixed commands unprivileged. The existing component
receiver admits only the Chronicle wrapper, not arbitrary registered root code. The exact
pinned OCI SDK rejects the old retention-list argument before HTTP; the separate GitHub custody
and nonroot access proofs have already passed. Merging this root file change before an authorized
transition can block root control; do not break or bypass that control to fix it.

## Proposed stable boundary

- One narrowly scoped owner-installed **policy maintenance launcher**, separate from routine
  game deploys; no shell, arbitrary path, arbitrary URL, sudo delegation to system commands,
  credential export, production scope, dependency installation or updater self-replacement.
- Admit one explicitly owner-approved protected-main candidate and exact bundle digest from
  a dedicated signer workflow. Routine game-source CI and ordinary Git merge authority do
  not imply permission to replace root code. Signed provenance authenticates origin, not
  benign behavior; root module changes need human review of the complete digest and diff.
- Fixed immutable maintenance launcher uses its own trusted verification implementation and
  fixed GitHub source/release endpoint. Verify exact signer identity, protected source SHA,
  manifest schema, bounded payload, exact old manifest and expected candidate root closure.
  The payload is only already-public reviewed source files; no database sources, keys,
  credentials, backups or runtime configuration may enter GitHub artifacts.
- For the first supported generation, only the registered-release existing module inventory
  and manifest are eligible. Wrapper, sudo rules, dependency lock/venv, launcher and all
  other components must remain byte-identical. Additional privileges/components require
  separate explicit approval, not a feature flag or supplied path.
- Stage a root-owned exact directory; reject writable directories, symlinks, extra files,
  missing files, untrusted roots and mismatched hashes. Verify the staged source offline.
  Require no active registered release transaction; use only the existing narrowly scoped
  host state guard/CAS, not a manual global deploy lock. Switch the entire library atomically
  with old generation preserved, then verify policy and status. On failure roll back only
  that exact generation. Durable recovery must distinguish every crash boundary. No
  database, backup, container, tunnel, journal or player-account mutations by maintenance.
- Automatic routine release operations should continue independently; only root-policy
  maintenance waits for the relevant registered journal to become idle. A signed previously
  approved predecessor remains available for rollback. Never silently widen scope on a retry.

The present host intentionally cannot install a new privileged launcher by itself. A one-time
owner-authorized maintenance installation is required; no arbitrary root command through
existing Run Command or use of an unrelated sudo wrapper is acceptable. Choose an authorized
operator route; do not make manual SSH part of routine releases. This exact root compatibility
fix can be combined with the transition, so the owner does not install individual files.

## Concrete candidate boundary (still DRAFT)

The package verifier reconstructs the exact installed generation manifest from the fixed
module inventory and immutable public commit, not a caller path or archive. It verifies
GitHub's signed authorization against the exact old and new manifest digests, pinned signer
workflow bytes, and source lineage. Unrelated later main changes may proceed; a change to any
module, wrapper, dependency or signer supersedes the authorization. The signer is a fixed
inline workflow with no checkout or provider credentials. It is not a generic root command.

Routine Git comments are not independent human root approval. Before the signer can be
considered usable, the owner must explicitly configure a separate public-repo GitHub environment
`staging-root-policy`: only the owner as required reviewer, prevent self-review enabled,
administrator bypass disabled, and only the branch `main` as custom deployment branch rule.
The candidate verifies those exact public provider settings and requires a bot-dispatched
job with the pinned workflow source; it fails closed if the environment is missing or weaker.
No runtime credential or paid plan is needed, but no environment has been created and no
signer run has been launched. The owner must see and approve the exact manifest before signing.

A concurrency issue matters before any real exchange: the old installed wrapper imports the
library before obtaining its journal lock. Atomic rename alone cannot prevent a Python process
from importing modules across two generations. The candidate wrapper therefore takes a shared
local generation lease before verification/import and retains it through the entire invocation.
The maintenance launcher takes the same lease exclusively, then the existing journal and host
guards, and checks active state; it does not place a global lock on Git or other games. This
means the original wrapper cannot be safely self-upgraded by a directory-only exchange. The
one-time owner-authorized bridge install must quiesce the old registered entrypoint and migrate
both wrapper and manifest together with durable rollback; the subsequent generation updates
keep that new wrapper byte-identical. The draft's one-time owner-only installer
`host/install-a1-registered-root-policy-control.py` accepts exact `plan`, `install` and `rollback`
forms with protected source SHA and candidate manifest digest. It verifies the previous
f86d238a4818357de6179ca162a99fa79ec8c08c generation (reconstructed manifest SHA-256
`e901508ff37b70954665db65a5b374f6efb0533c6b30eab1ac40d09b1c798258`), exact existing
sudoers and dependencies; requires idle journal and a quiet owner maintenance window, stages
complete root libraries and durable recovery metadata, suspends only the existing registered
entrypoint, observes old invocations without killing, swaps the exact library, and installs
new narrow maintenance sudoers last. A failed operation restores the old exact entry and
library where verified; explicit rollback retains root-owned evidence and removes only new
maintenance delegation. Initial bridge still requires native review and real owner approval;
never call this installer via the ordinary GitHub/OCI operator.

The candidate maintenance entry has fixed `apply <source> <old manifest> <new manifest>` and
`status <new manifest>` and `recover <new manifest>` forms only. The independently installed root-owned code reconstructs
candidate bytes, performs the review/signature check before the lease, rechecks source/review
and journal inside the lease, and retains the old exact policy. It never directly touches
containers, data, backups, Identity, provider credentials or the journal. Crash state remains
observable; a pending intent is not silently replayed. A native disposable ARM64 lab and
offline negative contracts exercise the real generation switch and concurrent import lease.
Recovery only rolls back a previously admitted pending intent using its exact retained
predecessor; it does not promote or undo an already committed generation. A repeated recovery
is read-only idempotent. Exact signed root policy requests use the established staging owner
dispatcher; the independent signer still requires human environment approval, and no new
root operation is effective before the one-time owner bridge. Hosted native tests are not
actual A1 install proof. Do not merge this draft until explicit owner approval of the reviewed
bridge and verified plan, and never enable the backup budget or sign a live receipt until the
root transition is actually observed. No paid plan, tokens or SSH are part of routine operation.

## Truthful Always Free backup admission

The existing root v1 budget receipt requires complete usage and must remain fail-closed.
The successful private bucket and actual A1 read-only proof do not satisfy that requirement.
Oracle's reporting may lag and the current-day request count is not verified. Do not sign
`complete_usage_verified=true` from the observed reported band.

A candidate v2 budget contract should distinguish **provider plan verified FREE_TIER with no
upgrade pending** from the **bounded complete report of billed data through the last closed UTC
day**. This is a conservative reported measure, not a realtime current-month total. No
PAYG/upgrade/unknown account state, incomplete or unknown meter data, missing consent, unverified
IAM, unverified region/bucket, date/month crossover, or expired receipt may authorize a new
object. Confirm the provider's no-charge Free Tier terms and current exact plan directly.
Use the conservative sub-1 GiB tenancy storage observation and reported under-25k request band;
retain the existing 24 MiB object and 256 MiB dedicated operational caps, exact create-only
object name, full encrypted readback, and authenticated isolated restore. The signed receipt
must state what was actually observed, including report cutoff and lag limitation; do not
relabel the old boolean. Short immutable transaction/lane/source-bound attestation, separated
provider-read and OIDC-signing jobs, no credentials with signer and no private data in artifacts.
Any schema change is a root-policy review decision, not an automatic fallback for v1.

Eight-day retention is minimum hold, not automatic deletion. First prove one isolated,
authenticated backup/restore without real player writes; sustainable rotation, capacity
saturation, allowed deletion scope and retention recovery need a separate explicit review.
Do not enable player PUT or claim rollback of a real game merely from a bucket/access receipt.

## Acceptance before any live update

1. Real pinned SDK interface tests without network, and root-owned disposable native ARM64
   install/reconcile tests for the entire exact generation.
2. Reject stale or foreign source, signer, digest, predecessor, path, extra/missing files,
   symlinks, concurrent state updates, changed sudo/dependency/entrypoint and active journal.
3. Inject crash before staging, before/after atomic swap and before/after verification;
   preserve old policy, backups and journal, and prove deterministic recovery.
4. Review the exact root capability and one-time owner-authorized installation before
   any merge/activation changing installed closure. Then prove actual A1 read-only
   installed-policy status and no runtime mutation.
5. Produce truthful signature against the exact transaction; prove isolated encrypted remote
   backup/readback/restore and authenticated before/after witnesses. Only then activate
   writable synthetic cross-browser save and separately permit real player saves.

Until all required evidence exists, keep the already-proven read-only Tactical canary and
normal unrelated frontend deliveries working. No production changes.
