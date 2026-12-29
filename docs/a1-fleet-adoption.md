# A1 / ShadowOps fleet adoption: expand before cutover

Updated 28 December 2026 after the first actual common signed component
publication and the Tactics private frontend rollout. This is a staged
operational decision, not an assertion that all games share the same runtime
or a grant to mutate production.

## Actual staging evidence and remaining ownership

| Game | Current architecture / last independently observed source | Immediate next step |
|---|---|---|
| Chess Studio | Own OCI watcher and root deployer, Pages and AI Worker. [52038173816](https://github.com/evilsysadmin/chess-studio/actions/runs/52038173816) exact `7495bcc`: backend, frontend, AI, live browser and checkpoint restore green. | Inventory installed watcher/control and compare resource/lock boundary; preserve successful sole writer. |
| Chronicles | Shared signed component controller restored [52356757824 attempt 2](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52356757824) exact API `ff8b47e`, authenticated E2E and [frontend](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52361964949) green. | Observe controller status without SSH. Runtime stays on existing Compose until actual rollback proof. |
| Tactics | Registered backend `c8b826d`, fixed read-only predecessor proved [52326430523](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52326430523). First private frontend [52363575516](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52363575516), routine update [52366585793](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52366585793) `2b47df9`, previous release preserved. | Authenticated browser and exact notes proof; then distinct signed backend candidate/custody and rollback. Frontend update does not replace backend. |
| Tactical | Protected frontend `6fbcda9`; registered save service descriptor is explicitly deferred. | Do not activate saves from a frontend release; isolated encrypted backup/restore and real fixture before admission. |
| Football | Registered frontend-only descriptor; [52343077737](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52343077737) protected `8e15819`. | Common source/receipt and queue gates, no game-specific A1 install. |
| Pawn Action | Registered frontend-only descriptor; [52028197531](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52028197531) protected `3253341`. | Exact queued release and shared-token rollback proof; no game-specific A1 install. |
| Black Protocol | Registered frontend-only private R2; [52359002958](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52359002958) `6d725de`. | Shared protected updater already reused by Tactics; preserve predecessor and test real rollback. |
| Star Adventures | Legacy protected frontend [52037174785](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52037174785) `b15780d`. No registered owned-backend descriptor. | Inventory legacy delivery and host ownership before classifying absence; keep existing publisher. |
| Snooker | Legacy protected frontend [52040473386](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52040473386) `110faf5`. No registered owned-backend descriptor. | Same inventory, protected delivery/rollback only until a game-specific backend is proven. |
| Bridge Squad | Sealed frontend routine [52130597681](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52130597681) `0bdeb84`. Current source notifier is skipped, owner dispatcher verified. No registered owned-backend descriptor. | Review source signal/admission before enabling automation; no A1 game-specific install by default. |

Historical receipts show the operation succeeded at that exact revision. They
are not a complete current host census, all-game authenticated play, or permission
to overwrite a live generation. Identity is shared, not a game-specific runtime.
The three unclassified legacy products cannot be treated as proven absence from A1.

## Priority blockers (no-go for real runtime cutover)

1. **Cross-repository host mutual exclusion is not proven.** Chess current
   source `7495bcc` watcher uses `/var/lib/chess-studio/deploy.lock`,
   while the Infra staging deployers use state-local `deploy.lock`s.
   GitHub concurrency does not cross repository boundaries. This is a
   source-level evidence gap, not an assertion that a particular race has
   happened. Do a fixed read-only census, then prove a single shared lock or
   documented disjoint resource domains with synthetic simultaneous operations.
2. **Real rollback is not proven for a changed stateful image.** Existing
   ARM64 Podman and Mongo rehearsals prove crash/rollback and fixture checkpoint
   continuity, not real live cutover. Tactics needs two independently signed
   compatible backend versions and exact backup/restore and real fixture
   recovery. Its frontend update is not a new signed backend candidate.
3. **Publisher contract convergence.** The common staging notifier covers
   several games; Chess, Chronicles and Star retain independent paths; Bridge
   signal is disabled/skipped and Tactics routine owner dispatch is verified,
   not yet the automatic source signal. Do not equate release success with
   queue-depth, supersession, authorization or rollback proof.
4. **No-op isolation.** The common inventory impact planner has a real
   Chronicles no-op [52365125557](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52365125557);
   use the same policy for other services as evidence permits, preserving
   pending exact-source recovery. No blanket paths filters.

## Distinct signed Tactics rollback fixture

The active Tactics API source `c8b826d` and new candidate `4f8aa4b` each
have an independently published signed GHCR digest. The earlier `f2ba66b`
image is not a suitable rollback: it predates the private-origin proof.
The native ARM64 hosted rehearsal verifies both pinned public manifests and
Sigstore bundles independently, pulls both by digest, and checks their actual
launch/package contracts. The disposable TLS Mongo and synthetic JWT
authority retain the same session through A → B → A. B reads the original
checkpoint, rejects a different owner and unsigned origin, persists a further
checkpoint, then experiences an injected freshness failure. A must recover
B's checkpoint and continue through the same session; all fixture images,
containers and volumes are cleaned up.

The actual hosted ARM64 rehearsal [52379531149](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52379531149)
proved both real signed versions and preserved the candidate checkpoint in a
disposable runtime; it does not touch the live A1, DNS, player saves or production.
Actual host resource/lock and recovery custody gates remain required.


The current common signed component controller accepts only the reviewed
Chronicles wrapper, not arbitrary future root code. Any new capability
requires a separately reviewed boundary; do not make a generic root shell
to avoid SSH. Normal updates use Git and the existing signed transport.
The owner dispatcher can now observe its status using
`/shadowops staging a1-staging-component-status <infra-main-sha>` and the
existing public status receipt, without sudo, private slots or workload
operations. This is evidence, not mutation authorization.

Prioritize existing correct functionality and operational simplification:
frontends with no owned backend should never require game-specific host work;
registered backends adopt the common runtime only after those audit gates.
Production and credential contract remain untouched.

## Fixed staging fleet metadata observation

Use the owner dispatcher only:

```
/shadowops staging a1-staging-fleet-census <exact-infra-main-sha>
```

This expands the existing nonprivileged OCI observation without installing
anything or granting any new host permissions. It observes six fixed wrapper
paths, four lock paths and four systemd units (Chess watcher and signal,
component timer, Identity v3 backup timer). Only `lstat` metadata and fixed
`systemctl show` LoadState/ActiveState are used; there is no file content read,
lock acquisition, Docker socket, process enumeration, account, Vault or database
access. Each path is classified as `root-file`, `absent`, `unsafe` or `unknown`;
inaccessible paths are unknown, not missing. Pairwise lock inode relationships
are emitted as `same`, `distinct` or `unknown`, never device/inode numbers.
Exact owner request, protected main and OCI result are verified on both sides.
The receipt is not a full host census or proof that any process uses a lock.

Source ownership evidence: Chess `7495bcc` watcher and root deployer reference
`/var/lib/chess-studio/deploy.lock`. Infra registered backend and runtime control
reference `/var/lib/shadowops/registered-backend.lock`; Chronicles uses the
staging state-local `deploy.lock`, and Identity uses its own
`registered-image-upgrade.lock`. The existing shared A1 guard checks the
Chronicles reserved ports, including stopped-container bindings, but it does not
establish mutual exclusion with Chess or all other workloads. The next step is a
reviewed shared or disjoint resource contract and a simultaneous-operation
rehearsal; the actual signed stateful rollback gate remains **NO-GO**. No change
to current active publishers or production is authorized by this census.


## Observed A1 state and shared staging gate decision (28 Dec)

[Actual A1 census 52380291565](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52380291565)
confirmed all six reviewed wrapper paths are root files. Chess watcher,
component timer and Identity v3 backup timer are active; the Chess signal
timer is inactive. The Chess and registered-backend lock paths are distinct
observed inodes. Chronicles and Identity lock metadata were inaccessible
(`unknown`, not absent). There were no host writes. The existing lock
implementation is **not a fleet-wide mutual exclusion guarantee**.
The independently signed Tactics stateful rollback fixture was also actually
verified on native hosted ARM64 [52379531149](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52379531149):
B wrote a new authenticated checkpoint, A recovered it after an injected
freshness failure, same session and disposable cleanup verified. Neither
observation authorizes live runtime cutover.

The next shared staging control must hold a single host mutation lease before
an individual publisher's existing service lock. A kernel lock alone is
insufficient: killing a writer releases it while host state may be unknown.
Persist the exact active owner/generation before mutation, serialize every
participant, and block other publishers on a recovered intent until exact
candidate or predecessor observation proves terminal state. An interrupted
prepared intent is observed, not replayed; a stale terminal generation cannot
run. A durable shared journal and OS lock are both essential. Implement and
prove these rules first in a disposable fixture using independent processes
and real process termination, without host permissions or real service code.
Production keeps its current publisher and lock. Do not mix it into staging
or assume disjoint resources until explicit review.

**Updated verdict:** GO for controlled read-only observations, signed isolated
runtime proof and existing protected frontend publication. NO-GO for moving
active stateful services to a new publisher: cross-repository gate participation,
actual A1 resource isolation and exact recovery custody are not yet proven.
No existing writer or root policy is replaced by the rehearsal.

## Decouple Tactical save-image lineage from frontend iteration

The existing read-only backend plan previously required the source to equal
current game main. Tactical's signed API candidate `1e81d8d` was actually
published in [52180937475](https://github.com/evilsysadmin/tactical-shadowops/actions/runs/52180937475),
digest `67e3e4f…`. At frontend main `9a6eba8`, the full commit comparison
was incomplete (300 file records), but exact immutable Git trees showed the
server subtree, copied operative roster/identity modules, image/save CI
workflows and Docker ignore inputs unchanged. Rebuilding the backend merely
because art or frontend code moved main would be needless toil.

The **read-only plan** may now observe a signed Tactical backend candidate
that is an exact ancestor of protected current main, provided the fixed
backend build and CI input tree identities match. It queries immutable,
nonrecursive Git tree objects along the reviewed paths, rejects truncated,
missing required, symlink or ambiguous evidence, verifies the exact signed
image digest and rechecks lineage before/after. An actual changed backend
input blocks it. The Tactics path remains exact-main. All existing mutation
and deployment gates retain their exact-main requirements. The result is
planning evidence only, not permission to provision or activate Tactical's
deferred save backend.

## End-to-end ShadowOps delivery contract

One source CI, one immutable candidate identity per actual component, one
Infra-owned admission/publisher/receipt protocol. A game's descriptor owns
its project, environment, audience, build-input closure, publisher profile,
resource budget, health and persistence contract; no bespoke host installer
or broad credential is part of adding a game.

1. Source CI independently produces test/provenance evidence and an immutable
   signed image or digest-bound frontend package. An unrelated frontend merge
   must not invalidate an unchanged backend; exact compatible ancestor
   evidence is distinct from an unauthorized moving-main deploy.
2. Infra re-admits the exact candidate, immutable lineage, protected identity,
   exact verified predecessor, custody and resource budget. Queue per game;
   shared A1 mutation resources additionally use the durable common gate.
3. Persist intent before a sole protected update. Uncertain outcomes are
   observed, not replayed; a newer main cannot silently replace an admitted
   candidate or evict an in-flight release.
4. Verify actual protected HTTPS, exact source/digest, guest denial and real
   authenticated checkpoint/health checks as appropriate. Record only bounded
   receipts; no secrets, real player data or protected packages in public
   logs/artifacts. Failed verification restores the exact reviewed predecessor
   and proves recovery, not just an acknowledgement. Missing evidence blocks.
5. Reconciliation and observation are owned by Infra/Git and the fixed host
   boundary, not operator SSH. Production remains separate; legacy publishers
   retain sole ownership until each real cutover and recovery are proved.

The shared mutation gate is now tested in native hosted AMD64/ARM64 fixtures.
For additional native evidence on the *existing A1*, the owner may invoke
`/shadowops staging a1-staging-shared-gate-pilot <exact-infra-main-sha>`.
This reuses the bounded non-root rehearsal transport with two files pinned to
merged `b0a0dc9`, six tests, a memory/disk preflight, process limits and exact
temporary cleanup. It does not acquire any live service lock or access
Docker, Vault, a real database, existing runtime, or root permissions. A
passing receipt proves the kernel/filesystem behaviour on A1, not that the
legacy wrappers already use the gate. The one future host policy extension
must explicitly admit a fixed shared gate component and bounded staging
operations; never use arbitrary root commands or a generic installation path.


## Native shared gate and installed publisher drift

[Actual A1 run 52386430192](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52386430192)
completed at 21:13:38 UTC, request 8164425241, Infra source `2e93f9a`,
pinned shared journal source `b0a0dc9`: six of six concurrent process and
crash-recovery tests passed as nonroot, temporary state removed and existing
services untouched. This verifies the actual host's kernel/filesystem
behaviour, **not** legacy writer participation or live rollback.

Before wiring the shared gate into the existing stable entry point, establish
the installed executable baseline. Reuse the owner-fenced fleet census (no
new workflow, credentials, permissions or SSH). Schema 2 adds exactly five
wrapper drift comparisons. The expected bytes and uid/gid/mode are derived
from the reviewed public Infra source/manifest of the admitted checkout;
Chess is separately owned and remains `unmanaged`. The unprivileged probe
opens only those fixed root-owned ordinary public-code paths, with no symlink
following, strict bounds, inode and metadata stability checks. It emits only
`match`, `different`, `absent`, `unsafe`, `unknown`, or `unmanaged`,
never source bytes, host digests, credentials, file contents or full paths.
The exact main and original owner request are checked before and after.
Unknown is not absent, and a different legacy Chronicles path is not by
itself a failed signed component deployment; the active signed component
receipt is independently required. A matching wrapper does not attest its
imported module closure, timer policy or actual use of a shared lock.

Keep the five reviewed source mappings in CI and use the same fixed census
to verify installed drift over time. Changes to a desired wrapper do not
automatically install it. For the future guard integration, the stable
entry point must acquire the common durable gate before the existing local
lock and record exact admitted predecessor/candidate identities before
starting the publisher. Recovery must inspect and verify rather than blindly
replay an uncertain write. All existing paths remain sole writers until
the corresponding capability is reviewed; no live root policy change here.


## Shared gate: first real publisher adapter, not yet enabled

[Actual schema-2 census 52389106567](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52389106567)
completed 21:29:29 UTC, request 8164824997, Infra `24ff63f`, zero writes.
Identity, registered-backend, runtime-control and component-control match
their reviewed executable source and mode. The legacy Chronicles wrapper
differs; its independently verified signed controller is a separate path.
Chess remains separately owned. There is no reason to reinstall every
wrapper. No complete imported module or common live lock proof yet.

The first candidate integration, `scripts/a1_release_gate.py`, uses the
existing component Store's root-private lock, atomic replace and fsync
primitive; it does not introduce another service or generic command entry.
The global journal owns an exact staging lane, candidate and predecessor
(source SHA, image digest, contract digest and advancing generation). An
owner-fenced adapter must independently verify admission, custody/backup,
capacity and exact predecessor. It persists prepared and applying before
invoking the existing fixed signed Chronicles staging publisher under the
local component lock. No arbitrary command, path, environment or credential
enters the journal. A local smoke transitions only to awaiting-verification,
not committed. A second trusted verifier must establish the exact transaction,
actual release, health and authenticated journey before releasing the global
intent; wrong, missing, stale or uncertain evidence blocks. A killed or
failed publisher retains the applying intent. Recovery observes exact
candidate or predecessor; it never blindly replays apply or rollback.
Generation lineage prohibits retry of a failed or already settled release,
including the same immutable identities disguised as a newer generation.
Only the Chronicle adapter calls its existing publisher; the other fixed
lane names reserve journal identity, not authorization or executable routes.

CI exercises the actual signed-component selection/runner entry using a
disposable Store, real lock, atomic journal, real process termination and
synthetic immutable receipts. The existing live controller, timers,
installer, root policy, sudoers and publishers are unchanged. This code has
no CLI and is not installed. The next adoption step is to bind the real
authenticated/predecessor/custody verifiers and ensure every conflicting
legacy path participates or is disjoint. Only then enable the fixed entry
point through a narrowly reviewed policy transition. No staged deployment
is redirected until that proof, no production is touched.


## Reuse the existing authenticated Chronicles delivery receipt

The existing staging API workflow already runs the full synthetic player
path (register ordinary account, start run, save/reload checkpoint,
progression, delete account). Its existing public artifact includes only
`generation.txt`: exact source SHA and immutable image digest.
[Run 52356757824 attempt 2](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52356757824)
has six successful ordered deployment/smoke/receipt steps. Artifact
18077133871 is 225 bytes; archive SHA-256 verified against GitHub metadata,
exact source `ff8b47e`, image `sha256:d485271f…`. Expected wrapper from its
immutable Infra source `50df523d` is `sha256:ee53e6f8…`; public API still
reported that source and healthy/ready at 21:37 UTC. This is a verified
historical authenticated journey and current public health, not a fresh
same-session rollback or current host image digest proof.

`chronicles_a1_release_evidence.py` consumes the **same** existing receipt:
fixed repository/workflow IDs, exact run and attempt, protected-main
ancestry, unique successful staging job, ordered mandatory steps, archive
digest/size and sole two-line file, artifact creation within that attempt's
upload step. The generation is run-id × 1000 + attempt, so a rerun or old
artifact cannot settle another transaction. It reconstructs the exact
reviewed wrapper hash from the immutable Infra revision and observes
public build before/after health. It returns evidence only, not a write
permit. To construct the gate's candidate-terminal receipt, the eventual
trusted integration must independently observe the exact running image
and contract before and after the read; a public build alone is insufficient.
An older successful run can never produce a rollback receipt.

The real artifact bytes, GitHub attempt/job metadata and current public
read-only check were exercised during development. CI uses synthetic
corrupt/old-attempt/skipped-step/production/incorrect-image examples. No
new artifact, gameplay test, secret, workflow or host permission is needed;
reuse the existing authenticated source runner and fixed reader when the
reviewed admission and runtime-observer integration is complete.


## Candidate: reuse the bounded host runtime observation

The existing root read-only runtime-control entry on A1 is explicitly
scoped to `observe-registered tactics-of-matthias`. It must not be used
to read another runtime by bypassing its installed policy. Prepare the
fixed Chronicles projection as a library for the **same future common
reader**, not another per-game operator or root shell.

`a1_chronicles_runtime_observer.py` reuses the already-reviewed projected
Docker inspect/listing functions and shared reserved-port guard. It checks
exact Chronicle API and tunnel container identity, immutable image reference
and actual image ID/RepoDigests, architecture and source revision label,
fixed staging resource/network/loopback/security constraints, the root-local
verified deployment marker and retained signed component slot. Loopback
health/ready and release source must pass; a second full projection must
match the first, covering runtime replacement during observation. It returns
only the exact admitted release identity, not raw Docker output, Env, config,
credentials, provider data or authenticated player data. The fixed future
root-reader function acquires existing ordinary component and service locks
read-only/shared (never creates a missing lock), in the same order as the
publisher. A future globally gated call must acquire the global lock first.

The existing installed Tactics reader, policy fingerprint, sudoers,
controller and manifest are deliberately unchanged. Tests use disposable
signed slots, projected Docker fixtures, fixed loopback response checks and
real lock contention. This is executable read-only library code, not a live
Chronicles receipt. Enabling it requires one reviewed common-reader policy
transition preserving the existing Tactics operation, exact hash/policy
admission and fixed Chronicle-only read capability, not generic privilege
or repeated per-game bootstraps. The signed controller does not allow
self-extension of its trusted root policy. No actual runtime mutation or
production change is authorized by this library.


## Proposed single common-reader policy expansion (owner bootstrap only)

V2 is a versioned expansion of the **existing** runtime reader, not another
per-game operator. V1 and its exact Tactics operation remain installed and
untouched until V2 is verified. V2 admits only:

* `observe-registered tactics-of-matthias` via the same read-only predecessor
  observer and exact semantic contract.
* `observe-chronicles <generation> <source-sha> <image-digest> <contract-digest>`
  via the fixed read-only runtime projection. Every argument is validated;
  no general execution, other games, production, Vault, or write route.

Reuse `host/install-a1-runtime-control.py --v2 <reviewed-main-sha>` as the
existing owner installer, not a second installer. It verifies the current
protected main checkout and all public source bytes, requires the existing
V1 policy and scope valid, installs the fixed versioned library and entry
beside V1, and validates complete policy bytes before installing only the
new exact read-only sudoers rule. The existing installer refuses replacing
any unknown existing file; a failed scope check removes only the newly
installed rule and preserves V1. No service is restarted. The V2 manifest
is included in the common installed inventory; its fingerprint includes the
exact code closure and Tactics semantic contract.

This is a proposed owner-authorized expansion, not a self-updating root
operator. CI rehearses side-by-side installation, exact scope and refusal
on disposable native ARM64; no real A1 command is issued by the PR. After
reviewed code and owner approval, install once, verify both read-only
observations through exact owner-fenced Git workflows, keep V1 until
successful verification, and only then contract. Gate mutation and
authenticated rollback remain **disabled**; this step only permits
bounded observation of the two staging runtimes.


## One common V2 observation from Git

After the explicit owner-reviewed V2 bootstrap, the same existing owner
dispatcher and OCI host-probe workflow can verify **both** staging runtimes:

```
/shadowops staging a1-staging-runtime-control-v2 <exact-infra-main-sha>
```

No manually supplied Chronicle source, image digest, run id or token. The
read-only runner discovers the current public build, selects its newest
unambiguous existing exact-name generation receipt, verifies the precise
successful attempt, archive digest/bytes and reviewed wrapper via the
existing evidence reader. No fallback to an older receipt on conflict.
Only the resulting immutable release identity is sent to OCI, using a fixed
bounded non-root program, previously verified host binding, exact installed
V2 entry hash and common policy digest. That program calls the two exact
read-only V2 operations and returns a compact finite receipt (no raw
projected Docker metadata, credentials or gameplay data). Infra checks
both observations against the independently expected identities and
rechecks the original owner request and exact main before and after.
The proof is read-only and does not settle a live gate or install anything.

The old V1 observer remains unchanged, and the V2 route fails closed when
the new operator has not been installed or differs. No automatic upstream
fallback, no deployment, and no new token: only the workflow's existing
ephemeral GitHub token with Actions read permission. After explicit
bootstrap, observe V2 once and compare with the existing V1/Tactics
receipt before contracting V1. State-changing gate adoption still requires
exact real admission/backup/rollback proof and common gate participation.


## Existing host queue: prevent staging jobs from evicting each other

The actual V2 fleet observation [52396124060](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52396124060)
passed at 22:13:33 UTC (request 8165892805, Infra `6c63139`);
Tactics `c8b826d` and Chronicles `ff8b47e` exact running images and
contracts matched, policy digest `1429f593…`, writes zero.
The new common reader is operating without SSH; this proves observation,
not live shared mutation admission.

At the same Infra revision the literal `shadowops-oci-host-operations`
group has 38 jobs across 22 workflows; every job used default
`queue: single` and disabled in-progress cancellation. GitHub's
[documented queue semantics](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency)
allow a newly queued job to replace an already pending one in this mode.
Historical actual [Chronicles API run 49784771869](https://github.com/evilsysadmin/shadowops-infra/actions/runs/49784771869)
and [Identity fingerprint run 51367908552](https://github.com/evilsysadmin/shadowops-infra/actions/runs/51367908552)
had cancelled host jobs with no executed steps after successful preceding
jobs. This is compatible with queue eviction, not definitive proof of the
cause of those specific cancellations.

Expand 32 jobs in 18 staging/read-only workflows to `queue: max` while
retaining exactly the same concurrency group, active-job cancellation
policy, credentials, source fences, env, and deployment commands. This
retains more pending operations subject to the platform's finite queue
limit; old exact-main/owner requests still fail closed when superseded.
CI inventories new group members and forbids silent single-queue or
active-job-cancellation drift. Six existing jobs explicitly excluded:
two mixed staging/production Chronicles API jobs and four CKA lab/account/
retirement jobs. They retain their original queue policy, so shared-group
eviction is not fully eliminated; separately review that scope rather
than implicitly change production or unrelated lab semantics. The group
is repository-local and is not the durable host lock or proof that
Chess's separate watcher participates. Live stateful cutover still NO-GO
until actual shared mutation/rollback evidence.


## Registered backend first-host admission without reinstalling

The registered backend control already has an explicitly reviewed
`inspect` operation and first-only release for Tactical and Tactics.
The old `backend-plan` reported custody metadata and signed candidate
only; it could not establish the installed wrapper/capacity/port in the
actual A1 without invoking the prepare path. Reuse the **existing**
fixed read-only host inspector from the same plan, now in the shared
host operations queue. Exact current source and signed digest, installed
wrapper hash and policy, available RAM/disk, port/network ownership
are checked before/after. Never pass a compatible ancestor into the
existing stricter root boundary: for that case, retain the read-only
source/custody evidence and explicitly report `source-not-exact-main`.
A bounded blocked receipt is diagnostic, not permission to bypass or
retry a different operation. No prepare, provider writes, image pull,
runtime start, DNS, production or additional root capability.

Tactical's source candidate remains distinct from frontend delivery.
The server-only encrypted backup PR is refreshed against current
protected main separately; its source/image CI must pass before any
actual host admission. Backend activation is still separate and
requires real custody, runtime and recovery proof.

## Registered backend common transition candidate (not installed)

The registered runtime uses the same durable release journal as the existing
Chronicles publisher. Both registered profiles use one adapter, no per-game
operator or additional Git workflow. The fixed adapter compares the private
Compose document against the exact predecessor rendered from its descriptor,
verifies both cached immutable images and the presently running API/tunnel
projection, then atomically replaces only that Compose document and calls the
existing API-only `up --no-deps --no-build --pull never` operation. It verifies
that the tunnel container and image do not change, checks the exact new
readiness/source and repeats the projection. No env file, database, tunnel,
DNS or persistent game data is rewritten. Descriptor-contract changes remain
blocked, and need their own expand/contract admission.

The global journal records intent before replacement under the existing
registered host guard. A local smoke is not a terminal result. Rollback
requires independently verified exact candidate failure and still-valid
backup/custody/capacity/signature evidence; it marks `rolling-back` before the
same fixed API switch back to the exact predecessor. It never restores an old
database over current writes. An unknown outcome, partial switch, process death
or foreign tunnel is a stop/observe case, not an automatic retry. An external
authenticated outcome is required to settle either direction. No lock is
added to game CI or frontend delivery.

**Deployment decision:** this is a stacked offline candidate, not an owner
approval or install. The registered inspector expansion and this adapter must
be reviewed together before a single bounded A1 policy transition. The final
installed operator needs a fixed signed desired-release data contract (not
executable scripts downloaded as root); the existing Chronicle-only component
consumer is not a general installer. Do not merge the inspector closure while
the old root policy requires exact main bytes, or call the local owner-only
upgrade via an unapproved remote root route. Existing publishers remain the
only live writers. The next acceptance criteria are genuine independent
backup/restore receipt, both signed native images, actual predecessor
observation, isolated transaction/rollback rehearsal and authenticated
checkpoint continuity before any real mutation. The current Tactical first
runtime remains private pending digest/receipt verification and DNS admission.

### Data plane and one-time control-plane transition

The desired release is canonical JSON with only a schema and the existing
journal transaction (fixed registered lane, environment, exact predecessor and
candidate generations/source/image/contract digests, deterministic transaction
ID). No commands, paths, URLs, credentials, database data, permissions, backup
contents, or caller assertions. The reader uses the existing Sigstore verifier
with the fixed future Infra release-data workflow identity, repository and
owner identifiers, protected main ref, exact source SHA and exact subject
digest; a change to main during verification stops admission. A signature is
only intent, not authority to replace anything.

The root-controlled evidence reader must independently establish both signed
images, unchanged contract, exact current runtime, available capacity and
credential custody. It must also obtain a private backup/restore receipt
bound to this transaction, predecessor and project, proving an independently
restored copy matches its digest, isolation from other databases and custody.
Proposed staging floor: backup <=24 hours old, at least seven days remaining
retention. The receipt and backup never leave private custody. A synthetic
receipt, public release artifact, a boolean in a manifest, or a historical
copy outside this scope cannot authorize a live switch. Authentication
continuity is checked separately by the journal before and after the switch.

**One-time bootstrap, not yet enabled:** install the reviewed immutable reader,
fixed registered API switch and journal as one versioned owner-approved
control-plane generation. Keep the existing registered first/inspect and
Chronicles legacy publishers during expand. Prove the installed file closure
and policy before enabling any new mutation verb; do not make a generic
root-command dispatcher or execute arbitrary downloaded Python. Then
routine workflows publish only signed data; the installed operator maps a
closed lane to local trusted descriptors, never caller parameters. The
existing root-only registered-policy upgrader is not an allowed OCI operation;
the Chronicle component publisher cannot install this new capability.
Do not activate, merge the changed installed closure, or retire the previous
path until the exact coordinated transition is authorized and all live evidence
is available. A real release-data signer/publisher and private backup reader
remain to be integrated; the new decoder and admission composition are
offline validation contracts, not live authorization.

The separate hosted native ARM64 Compose rehearsal exercises the actual
registered adapter, API-only Compose helper and durable journal with the
existing disposable synthetic images and a fixture volume. It checks container
image identity, preservation of the unchanged tunnel container across forward
and rollback, an explicit 503 journey, and persistence of the authenticated
fixture checkpoint after rollback. It is not a test of the actual registered
descriptor, real backup custody, or a live A1 mutation.

### Registered private persistence boundary

A common BSON-level backup reader uses a Mongo snapshot session and fixed
staging database/collection per registered profile. It requires the exact
dedicated database read role and explicit denial outside its scope; it will
not accept the existing readWrite runtime principal or fall back to a
non-snapshot read. The existing per-game runtime bundle currently has only the
runtime principal. Provisioning reviewed backup-only database access and a
separate protected AES-256-GCM key under existing private custody remains an
explicit part of the one-time transition, not a new GitHub token. The reader
neither provisions credentials nor exports any actual game data.

Private create-only archives are bound to project, collection, exact
predecessor/transaction and retention; raw BSON is bounded and round-tripped
before authenticated encryption. The logical snapshot hash differs from the
ciphertext hash. A restore comparison reopens authenticated private bytes and
checks the entire canonical BSON sequence, age and retention. It produces no
public artifact, no automated data restoration and no claim that a target is
isolated merely because rows match. A real bootstrap needs a trusted separate
restore destination and independent custody/role evidence; the current CI
uses two disposable Mongo instances and synthetic credentials/records only.
The current module is not installed or callable via a live workflow.

### Registered backup credential admission (expand, held until reviewed)

The existing registered staging Mongo workflow has a distinct owner-confirmed
`backend-backup-prepare` mode for the two registered games. It reuses the
existing Atlas API identity and OCI Vault, verifies the exact signed game source
and private runtime Mongo candidate, and binds to the same Atlas cluster and
database. No new GitHub secret or runtime credential is required. The only
new authority is one separate built-in `read` principal per staging game, with
its own random AES-256 key in a fixed create-only Vault entry. Vault is committed
before the Atlas POST; reruns reconcile the same exact username and metadata
rather than modifying an existing user. Cross-mode owner comments, other
games, production, nonmatching source or credential drift are rejected.

The host-side reader uses the existing instance principal to read that exact
private bundle and confirms its database/host against unchanged runtime
custody, refusing the runtime username. The resulting URI and key remain
private to the future installed operator. The preparation receipt establishes
only provider metadata, not effective privileges, snapshot/restore, external
retention, or authorization to deploy. No live preparation or backup is
performed by this draft. The common operator must still perform authenticated
scope, private restore and retention verification before any stateful switch.

### Registered backup remote custody (candidate, not installed)

The fixed private OCI bucket reserved for this contract is
`shadowops-staging-registered-backups`. Its existence, compartment, IAM scope
and account free capacity **are not established**. The operator must first
verify those facts using its existing instance principal. The adapter does not
create a bucket, create or lock a retention rule, create public links, delete
objects, or use a production bucket. It checks private Standard storage,
disabled versioning, exact ownership labels and no pre-authenticated links;
a bounded complete inventory must fit a 256 MiB/256 object dedicated budget.
This local cap alone is not proof of account-wide Always Free eligibility.
A separately verified account budget is mandatory for each new PUT.

Only authenticated ciphertext for an exact staging transaction can be uploaded
to its fixed lane/transaction name. The PUT uses If-None-Match: * and no
automatic retries; an ambiguous response stops and a later check may recover
only the exact existing object. A full bounded GET compares the ciphertext,
not merely metadata. The provider's object last-modified timestamp and an
observed eight-day retention rule must support the backup's claimed expiry
(at least seven days remaining); both policy and inventory are rechecked.
No permanently locked retention policy is introduced by this work.
The common release gate now requires remote readback and observed retention,
as well as the independently isolated local restore with matching ciphertext
and logical digest. Local-only or metadata-only evidence cannot admit a live
stateful release. No real backup has left the A1 in this draft.

### Registered common operator orchestration (candidate, not installed)

One controller binds the verified desired release to its exact Infra SHA and
the installed policy hashes, then checks the immutable backend contract,
both image signatures, the exact prior first receipt or committed journal,
capacity and the cached predecessor. Read-only plan does not pull or capture.
Apply needs the scoped private backup/restore/remote receipt and authenticated
predecessor, then pulls only the exact candidate API image; the existing
durable gate and API-only Compose primitive perform the switch. Terminal
verification holds both existing guards, does not require the game main to
remain frozen, and independently checks the exact live image and authenticated
journey. Explicit rollback uses only the existing predecessor archive and
requires definite candidate failure; it cannot capture or upload new player
state, replay an ambiguous switch, or recreate the tunnel. A repeated exact
terminal candidate is a verified no-op.

The private backup operation now connects these layers: scoped Mongo snapshot,
immutable local encrypted archive, actual isolated restore callback and
root-private comparison receipt, exact remote readback and bounded retention.
On interruption it reuses the same archive; rollback refuses missing local
restore proof or missing remote copy. The native Compose lab is required to
exercise the common operator with real isolated API switching and checkpoint
continuity, with explicitly synthetic private/provider admissions. Actual
isolated Mongo restorer and authenticated journey proof producers for the A1,
provider scope/free budget, and the single reviewed bootstrap remain required.
No live entry point is enabled by this draft.

### Offline restore proof boundary (candidate only)

The common registered operator's fixed restore adapter uses a cached immutable
ARM64 Mongo image under the dedicated unprivileged runtime account. It checks
network-none, no published ports/binds, read-only rootfs, actual tmpfs mounts,
rootless cgroup CPU/memory/swap/PID limits, exact image and container ownership
before passing bounded BSON through stdin. MongoDB listens only inside that
isolated container; the returned BSON is read back via `mongodump` and compared
byte-for-byte in record order. Database and input files are tmpfs only. No live
DB address, credentials, writable volume, external port or arbitrary image
enters this adapter. Cleanup is required before reporting success. Real A1
installation, cached image, host swap/capacity and dedicated account admission
remain explicit preconditions; the hosted native fixture is not live proof.

### Tactical first-receipt recovery and DNS admission (staging only)

A failed OCI first-workflow result is not a successful first receipt, even
when subsequent provider metadata reports exit zero. The normal DNS entry
still accepts only its original successful first job. A separate exact owner
`backend-dns-recover tactical-shadowops <infra-sha> <source-sha> <failed-first-run>`
request binds the historical failed job to its unchanged owner request and
exact staging source (at most seven days old). It then requires a **fresh**
read-only inspection on the verified A1: the private root first receipt,
signed immutable image and exact runtime projection must all match; an
independent loopback observation must verify readiness, release SHA and
anonymous API refusal. No first transaction is rerun. Missing/ambiguous
evidence means no DNS write. Only after these observations may the existing
owned-tunnel DNS path create a CNAME, with unchanged exact ownership,
hostname and anonymous/private-route verification and rollback of only the
new exact record. No frontend or production publication is authorized by
this operation. The root inspector remains pending its coordinated policy
transition; no live recovery has been performed by this draft.

### Fresh authenticated evidence for the common registered operator

The registered operator first issues a short-lived root-owned challenge after
verifying the exact signed intended release, current installed policy, durable
journal phase and private running image projection. It retains the canonical
challenge as an atomic mode-0400 file. Its compact public token fits within the
OCI inline output bound; the transaction ID already binds the full generation
and contract. The browser workflow is deliberately outside the runtime guard:
it receives only this inert token via the exact protected-main owner dispatcher.

The browser job has no OIDC or attestation-write permission. For Tactics it
reuses the existing authenticated desktop/mobile checkpoint and release-note
journey; for Tactical it requires the protected save relay, matching session
subject, exact frontend SHA, real save read, same synthetic checkpoint across
contexts, mismatched-subject denial and logout. No game action, real player
credentials, snapshot, subject or checkpoint data is logged or uploaded. Only
the fixed success output from that job enables a separate secret-free signer
job. That job reconstructs the deterministic success-only receipt, verifies
the immutable owner request/current Infra revision, and attests the receipt
via the fixed workflow. No public downloadable artifact is created.

The root reader reconstructs the same bytes from its private challenge,
requires the exact signer and Infra source, checks expiry and the journal,
and independently projects the expected runtime before and after signature
verification. It cannot accept a caller-supplied receipt or a stale nonce.
Unrelated game main changes do not prevent issuing a fresh challenge for a
durable active transaction. The browser signer is success-only: timeout, 401, generic edge 503, missing
signature or ambiguous edge failure never authorizes rollback. The separate
private failure reader requires the exact running candidate's unchanged
container/image identities and contract, exact loopback /api/release and two
explicit application /api/ready 503 {ok:false} responses. It rejects timeouts,
wrong release, recovery to ready or generic error bodies, and never opens
public readiness routes. This permits an exact local failure classification;
the installed executable boundary and actual provider receipts remain
necessary before enabling live writes. Tactical requires its previously
unpublished owned DNS and save credential binding first.

### One coordinated registered runtime bootstrap (owner-only)

The fixed installed inventory now includes the registered release controller,
its exact 28-module repo closure, dedicated hash-pinned ARM64 Python 3.12
requirements, wrapper and narrowly scoped sudoers entry. The existing Identity
OCI venv remains untouched. The installer provisions a separate root-owned
dependency environment, checks every installed dependency path, verifies the
actual OCI SDK/PyMongo/AES-GCM imports, initializes only the new private empty
journal/directories, and atomically installs the exact policy. It upgrades the
existing registered first/read-only wrapper under the same known host guard.
The installed-file inventory also identified unchanged-scope code drift in
the V1/V2 readers and existing Chronicle component receiver. The same owner
bootstrap exchanges those three exact verified predecessor libraries under
their existing guards, rolling all exchanged directories back on failure;
their existing entrypoints, sudoers, units and timers must remain byte-identical.
This avoids breaking the existing read-only fleet evidence or requiring another
SSH command for each affected component.
An existing different policy fails closed; no old state, game service, backup,
Vault secret, tunnel or DNS is deleted or modified by installation.

The final owner-only bootstrap command uses the exact *reviewed, merged*
Infra SHA, not a feature branch or a mutable remote script:

```sh
sha=<reviewed-exact-merged-sha>
cd /opt/shadowops-infra
sudo git fetch origin main
sudo git checkout --detach "$sha"
sudo /usr/bin/python3 -I -B host/install-a1-registered-release-control.py "$sha"
sudo /usr/local/sbin/shadowops-registered-release status
```

Unrelated protected main advances are permitted only after the current main
is independently fetched and proven a descendant containing byte-identical
privileged modules, both wrappers/sudoers, dependency lock, installer and
helpers. A changed privileged byte blocks. No manual freeze or arbitrary
automatic root upgrade is introduced.

Subsequent owner-only GitHub issue operations accept only exact
`a1-registered-release <infra-sha> status|plan|challenge|apply|settle|rollback ...`
with two fixed registered staging lanes, data-only arguments and exact wrapper
hash. OCI sends the admitted command once; missing/ambiguous state requires
inspection, never replay. The controller will not capture a new save backup
or apply an image unless a freshness-bounded budget token from the future
fixed provider signer is verified, an exact authenticated predecessor
challenge is attested, and the scoped Mongo reader, remote private storage,
retention and actual isolated restore all pass. Rollback uses an existing
verified backup only and exact definite local failure. The separate budget
signer is not yet enabled; the observed approximate account storage is not
spend authorization. No game or production writes follow from bootstrap alone.
