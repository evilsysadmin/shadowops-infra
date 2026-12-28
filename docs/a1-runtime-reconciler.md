# A1 as a staging runtime, not a collection of release operators

**Status: offline proof of the release state machine.** No new service, host
privilege, sudo rule, Docker access, Vault access, network call, or production
change is provided by this slice. No existing game is enrolled. Do not equate
planning or passing simulated tests with a migrated or deployed runtime.

## Why change the architecture?

We have a good building block in the existing registered backend admission,
shared A1 collision guard, Identity backup/restore and serialized game delivery
contract. The problem is the operational coupling between these components:

- On 27 Dec, the signed Identity upgrade through the owner dispatcher succeeded
  ([52136576728](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52136576728)).
  An independent v3 backup verification succeeded, yet Chronicles deployment
  [52164455833](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52164455833)
  was blocked by the old installed backup consumer. Git main had the correct
  reader, but the root-owned A1 executable did not. The safety gate is correct;
  the deployment protocol is fragmented.
- `host/registered-backend-staging.py` verifies a root-installed module manifest
  and only admits `inspect` and reviewed first deployment capabilities. The
  older Chronicles and Identity operators have their own entrypoints, policies
  and upgrade steps. A new arbitrary remote root command would solve neither
  lifecycle coupling nor reliable recovery.
- A1 is a shared, small host, with staging and production resources already
  present. The previously observed allocation was 1 OCPU / 6 GiB; that is not
  evidence of spare CPU, RAM or storage now. Installing Kubernetes would add
  surface area and overhead, not remove the need for a release contract.

The target is one product-neutral **staging runtime protocol**, not one process
with unlimited authority and not a rewrite of every gameplay server. Keep the
existing publisher, identity, persistence and guest-denial contracts until each
replacement is proven. See [A1 Atlas standardization](a1-atlas-standardization.md)
for current read-only evidence and [serialized delivery](game-deployment-queue.md)
for the normative queue rules.

## Target boundaries

```text
Game repo: CI + exact source/artifact attestation, no provider writer
               |
Infra: reviewed static service catalog + exact ordered release admission
               |  bounded signed release envelope (no arbitrary script/args)
               v
A1: unprivileged reconciler -> read-only evidence -> persistent transaction journal
                             -> fixed privileged executor, separately installed/reviewed
                             -> Compose service with loopback-only runtime
               |  exact candidate, guest/Identity/backup/save continuity receipts
               v
Infra release receipt / observability / existing edge publishing gate
```

- **Desired state:** versioned Git catalog describes service identity, resource
  budget, isolated network/ports and custody roles. A release queue item
  references an immutable signed image, exact source SHA and digest of the
  reviewed, non-secret runtime contract. No caller-supplied command, file path,
  env contents, host port, arbitrary Compose YAML, volume mount or Docker flags
  enter the privileged executor. Actual catalog management uses the existing
  registered backend descriptors rather than creating duplicate per-game
  config. The pilot below is deliberately not a real service catalog entry.
- **Admission:** preserve exact source lineage and explicit known predecessor
  before any host mutation. A newer Git main must not invalidate an admitted
  transaction for unrelated changes, nor silently replace it with a new one.
  Freeze relevant policy, verify signatures against a separately provisioned
  trusted key/issuer and validate the digest locally. Git write access alone
  must not confer root execution. A genuine shared/security policy change
  fails closed at the next mutation boundary. Do not admit a release based on
  latest-main polling or the simulation's input flags.
- **Reconciler:** unprivileged process, no Docker socket (Docker control is
  effectively root), no broad cloud token, no arbitrary SSH, no cloning and
  executing Git source. Event-driven wake from the existing owner/admission
  channel; at process restart reconcile any incomplete durable transaction
  from observation. This is not a new periodic deployment-polling mechanism;
  preserve the queue contract. An optional later watchdog can observe only,
  never admit or deploy. The planner is a pure function. A separately reviewed
  typed journal/receipt adapter is the next code slice.
- **Executor:** narrow fixed verbs (observe, start exact admitted candidate,
  observe health, restore exact known predecessor) after checking the common
  host lock, owned service target, immutable runtime contract and expected
  journal phase. No generic `sudo`, shell, OCI Run Command contents, Docker
  API, provider operations, or self-updating root interpreter. Keep production
  resources outside the executor's service allowlist, networks, paths and
  credentials. The executor and trusted policy update require a distinct
  reviewed signed bootstrap/upgrade mechanism; no root installation is assumed
  here. Use separate read-only observer APIs, not `docker inspect` environment
  dumps. Reuse existing shared A1 collision and capacity guards, not a parallel
  unchecked lock.
- **Data and edge:** OCI Vault/host custody remains external to Git and scoped
  per service; no credentials in desired-state objects, releases, logs or
  public GitHub artifacts. Cloudflare provisioning stays a separate privileged
  Infra operation. Runtime publication requires exact live identity plus
  existing guest denial/Identity proof; it is not done by the host agent. Keep
  DB migrations separately admitted, backwards-compatible with the previous
  image; never auto-restore a shared or production database. Actual rollback
  must verify the right player's persistent state and continued session, not
  merely a process health check.

## Phase 0: a disposable state machine (implemented)

Run without host or credentials:

```sh
python3 -B -m unittest discover -s tests -p test_a1_runtime_reconcile.py -v
python3 -B scripts/a1_runtime_reconcile.py tests/fixtures/a1-runtime/prepare.json
```

This produces an inert `prepare-journal` recommendation with `writes: 0` and
`mutation_authorized: false`. All data is synthetic, fixed to
`disposable-runtime-pilot`, `environment: staging`, `mode: simulation`.
No external issue, workflow output, supplied JSON receipt or code path can turn
this into live authorization. Production and any real project name are refused.
The CLI has a bounded JSON input, rejects duplicate keys, and emits only fixed
status/reason, generation and transaction identity, never raw input or errors.

The identity of a release is `(generation, source SHA, image digest,
non-secret runtime contract digest)`. Generations are monotonic within the
future already-admitted project queue. The transaction hash binds project,
environment, exact candidate and exact predecessor. Evidence attaches to the
candidate or predecessor, not to an unscoped boolean or mutable tag. Simulation
receipts are fake; real evidence will additionally need trusted signature or
local observation origin, freshness and exact runtime/nonce binding before it
can become authoritative.

| State confirmed in journal / live observation | Next model action |
|---|---|
| Exact live predecessor, candidate admission, backup, rollback image and capacity | Persist prepared intent |
| Prepared + same verified predecessor | Record applying phase **before** one mutation |
| Applying + exact candidate observed after restart | Verify candidate, do not replay start |
| Applying + unknown outcome / predecessor still observed | Observe and hold, do not blindly retry |
| Candidate process healthy + exact authenticated journey | Record commit, future same verified candidate noop |
| Candidate unhealthy or authenticated journey fails + exact rollback evidence | Persist rollback intent **before** restoring prior image |
| Rolling back + exact predecessor and journey verified | Record rollback; retain failed generation, never silently retry it |
| Out-of-order generation, equivocal digest, unknown live identity, receipt mismatch or stale predecessor | Hold, diagnose; no mutation |

Tests exercise successful release and repeated noop, two queued generations
without cancellation, crash/unknown outcome, candidate appearing before the
applying journal, green health with failed journey, missing rollback proof,
terminal drift, refusal of production and arbitrary command fields, bad JSON,
and duplicate keys. Result is a model of failure semantics, not an actual
shared lock, persistent host journal, image verification, or authenticated
rollback proof. A failed operation is not a release receipt.

## Expand/contract plan with gates

1. **Offline (this change):** state machine and tests only. Preserve existing
   host operators and live CI/fleet selectors. No new environment secret or
   workflow dispatch path.
2. **Shadow observer:** reuse the existing fixed `inspect` and shared guard
   contracts to generate *local* minimal exact observations. Compare against
   the current operators' receipts for one existing staging backend (read-only;
   don't adopt or start anything). Detect stopped/duplicate containers, mount
   drift, invalid signature, missing fresh backup, overbudget and collision;
   no logs with secrets. Do not grant the new service Docker group/root.
3. **Local disposable journal rehearsal (initial slice implemented):**
   `scripts/a1_runtime_rehearsal.py` uses a private, exclusively created temporary
   fixture directory; it cannot adopt caller-selected service directories.
   Atomic journal and fixture writes use file fsync, rename and directory fsync,
   alongside a nonblocking file lock. The 7 additional tests use actual child
   process SIGKILL before journal rename, after durable apply intent, after the
   fixture apply, after rollback intent and after the fixture rollback. A second
   process contending for the fixture lock is refused. Reopening durable state
   after death proves no blind fixture mutation replay, exact rollback journal
   outcome, and byte-identical synthetic save record. The process kill is only
   in test code; the script has no service-control entrypoint or live adapter.
   Run `python3 -B -m unittest discover -s tests -p 'test_a1_runtime_*.py' -v`.
   The journal rehearsal runtime image, health and save are JSON fixtures, not
   the live shared A1 lock. A further two tests exercise an **actual localhost
   HTTP process** and SQLite persistence (separate disposable app fixture,
   synthetic release identities and session token). A real authenticated HTTP
   request writes a checkpoint on A, verifies same cookie/subject/save on B,
   and confirms a separate subject sees only its own state and unauthenticated
   requests are denied. In a separate case B has green health but returns 503
   on authenticated journey; the journal requests exact predecessor A and the
   harness terminates B, starts A, verifies cookie and checkpoint continuity,
   then allows another persisted write. Journal no-op/hold retains exact live
   observation. This is actual local process/database behavior, but **not**
   ShadowOps ID, a real game save, an OCI image or live A1 rollback. No actual
   Docker or root access. Next reuse the existing shared host lock and capacity
   evidence contract, observing one real staging backend without mutation,
   before the separately reviewed executor. Test wrong-image,
   changed policy, missing backup and unexpected runtime without touching A1.
   Only an explicit approved bootstrap can install a privileged executor.
4. **Staging disposable pilot:** only after actual measured ARM64 capacity and
   shared-lock/port admission, explicit scope and approved bootstrap. Use a
   non-production disposable service and a test identity/Vault role, never
   production or existing player accounts. Demonstrate two close queued releases,
   host/process restart, same-runtime noop, real authenticated session and
   persisted-state rollback. Check guest denial and exact SHA/digest; preserve
   the prior working services, cap resource use and abort if capacity is low.
5. **Per-game adoption:** requires the existing staging audit GO decision with
   actual stability/scalability/idempotency/recovery/concurrency/manual-toil and
   rollback evidence. Expand one reviewed service; both protocols remain
   available until observed successfully. Contract only after a measured
   rollout and reproducible rollback, with explicit removal of obsolete root
   capabilities and credential consumers. No fleet-wide replacement, no
   production rollout in this effort.

The current Chronicles repair stays its own controlled recovery; this design
is not an excuse to bypass its authenticated backup requirement. No additional
per-game root installer is introduced by this proof.

## Disposable Docker executor evidence

The path-filtered `a1-runtime-container-lab.yml` workflow exercises the
transaction with real containers on a GitHub-hosted disposable runner. It
builds two fixed synthetic fixtures, starts a non-root, network-isolated
container from its exact local image ID, retains a named fixture volume,
and proves that a healthy replacement whose authenticated journey fails
is restored to the exact predecessor with session and checkpoint intact.
The executor owns only its randomly named and labelled fixture resources;
no existing service, host mount, exposed port, registry credential or
provider token is used. It cleans up only its own resources.

Local image IDs in this lab are **not** signed registry manifest digests.
A green result proves the Docker boundary, not live A1 admission, real
Identity/gameplay continuity, or a production rollout. The existing
publisher is still the sole writer. The installed registered backend policy
allows only its reviewed operations; the root installer explicitly excludes
OCI Run Command. There is no verified rootless Docker engine on A1. A separate
reviewed, narrowly scoped bootstrap and signed candidate proof are required
before a disposable service can be admitted on the shared host; no generic
root or Docker socket access is implied.

The next expand step builds exactly the same synthetic fixture pair on a
native GitHub ARM64 runner. Both x86 and ARM64 Docker lifecycle checks must
pass before protected main may publish two SHA-and-variant tagged candidates
to a dedicated GHCR package using the workflow token. The workflow verifies
the attested digest against the exact repository, signer workflow, protected
main source and SLSA predicate before reporting the candidate. A partial pair
or superseded source cannot establish admission. There is no live deployment,
registry visibility change, provider token, or host installation in this step.
Only the four explicitly allowlisted fixture files are in the Docker context.

## Bounded rootless pilot executor

The actual A1 probe returned `candidate=tools-only` (Docker, rootlesskit,
uidmap and positive user-namespace maximum; no per-user socket). Both exact
signed ARM64 synthetic fixture manifests are anonymously readable. The next
executor uses only those immutable images, revalidating their provenance,
repository and owner IDs, ARM64/non-root/variant labels and exact manifest
binding. It is not a general container launcher.

`a1_runtime_rootless_pilot.py` will refuse to start if a safe existing per-user
systemd manager or required trusted executable is unavailable, or if fresh
host memory/disk is below 3 GiB/4 GiB. It creates a single transient user unit
with hard memory 1 GiB, CPU 50%, 128 tasks and 240-second deadline. Inside the
unit it verifies real cgroup-v2 files before starting its private rootless
daemon. The daemon uses only its temporary socket and data root, rootless
security options, cgroupfs, no bridge, no published ports, and the fixture
containers have network none. The same journal and journey harness from the
hosted Docker lab is used; only its image acquisition and Docker endpoint
differ. The only image cleanup is exact fixture IDs. The outer user unit must
be terminal/unpopulated and its private temporary tree removed before an
overall success receipt. It never uses the existing Docker socket, sudo,
a persistent user unit, group changes, or a real service.

This slice is code and offline boundary tests; it is not the remote admission
path or evidence that these prerequisites are satisfied on A1. A separate
exact-source owner-fenced command must pin the reviewed code and execute it
non-root. Refusal does not imply authorization to install or change privileges.

## First real-service adoption: decision record (28 Dec 2026)

**NO-GO for cutover. Expand only.** The current publisher remains the sole
writer for Tactics. The following evidence identifies the next actual gate,
rather than adding another synthetic rollout:

| Gate | Evidence / result |
|---|---|
| A1 native rootless isolation, capacity, rollback, cleanup | [52263547525](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52263547525): signed fixture A/B, dedicated constrained Podman user, no existing service modified |
| Real Tactics binary with authenticated persistent checkpoint | [52269235977](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52269235977): native ARM64, signed source `c8b826d`, TLS Mongo/SCRAM, synthetic JWT/HMAC, failed authenticated freshness despite readiness, same session/checkpoint after rollback, clean private store |
| Existing predecessor source observed | [52189747062](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52189747062): source and catalog matched, zero writes; **not** observed loaded digest, ownership, custody or live authenticated journey |
| Existing predecessor Docker identity and non-secret runtime contract | Pending real host observation: `a1_runtime_adoption_observer.py` projects only fixed metadata for the exact registered API/tunnel and all reserved binds, including stopped containers. Verifies visible digest binding, non-root/read-only constraints, memory/CPU/pids, network, loopback and no mounts, anchored to the existing catalog. Repeat census after readiness. No new CLI, root grant, executor or installed host reader. |
| Two independently signed deployable game versions | Pending: older signed source `f2ba66b` predates the required authenticated origin proof; not an acceptable rollback. Lab B is a distinct local image of the **same binary**, not a second signed release. |
| Real staging publication and authenticated journey | Pending first private R2 publication. The existing common staging provision credential is not yet verified. No broad fallback from other games' credentials. |
| Actual staging canary and rollback before contract | Pending. Needs scoped synthetic player account on real staging Identity (never a normal player's account), fresh existing custody/backup proof, distinct signed candidate, exact live predecessor and admission, bounded capacity and safe rollback. |

The old installed registered backend inspector is *first-only*: it deliberately
rejects an existing runtime. The dedicated A1 pilot entry accepts only a fixed
synthetic fixture with no arguments. Neither should be widened into a general
root command. The new observer helper is only a library; even exact digest
projection does not prove signed provenance, authenticated gameplay or
authority to mutate. Do not copy it to A1 or invoke it with elevated privileges
as a workaround.

### Cutover protocol to review before any installation

1. Preserve the existing catalog, Vault custody, tunnel, protected edge and
   sole writer. An exact first-release record and actual loaded digest become
   the immutable predecessor; report drift rather than importing it.
2. Install **one reviewed bounded runtime boundary** after the scope is
   authorized, not a new root installer per game. Its API accepts only fixed
   verbs and references against the staging registry. The fixed observer
   adapter above is separate from the writer; no arbitrary commands, paths,
   ports, Docker flags, env values or Compose templates are accepted. Use the
   existing owner dispatcher and shared lock. Neither Git writes nor public
   issue text alone confer host permissions.
3. Qualify a second independently signed game revision; verify both provenance,
   rollback compatibility, actual staged custody and available CPU/RAM/disk.
   A rootless candidate must use distinct private resources and must not
   borrow the production or existing player database credentials during this
   rehearsal. Do not replace the live tunnel or route with a candidate.
4. Exercise an explicitly approved disposable staging account and checkpoint
   through the existing protected edge, including guest denial, candidate
   auth/freshness failure, exact predecessor and same session/checkpoint
   recovery. Keep artifacts limited to redacted fixed evidence and SHA/digest.
5. Freeze writer ownership under the shared lock. Only after the audit
   verdict admits a verified real-game cutover may a reviewed transaction
   change which publisher controls the service. First prove rollback and
   recovery on staging; contract away legacy credentials/operators only
   after the new sole writer has been measured. No production changes.

This is a plan for the shortest next gates, not an authorization to deploy
or evidence that any of the pending gates have passed.

### Common control boundary, initial read-only admission

The next slice prepares `/usr/local/sbin/shadowops-runtime-control`.
It is intentionally **not** the runtime writer. Its first allowed verb is
`observe-registered tactics-of-matthias`, with exactly those arguments:
the existing OCI agent user can invoke only that fixed root-owned reader.
The dedicated non-root Podman pilot retains its original separate scope.
There is no shell, arbitrary Docker command, Docker socket membership,
Vault read, service start/stop, provider operation or production access.

A one-time owner-approved install of the exact reviewed Infra main records
the root-owned entry, library and public catalog hashes. It validates the
checkout/remote revision and only normal reviewed blobs, uses the same
registered backend lock, checks the complete installed inventory, and
installs the exact sudoers rule last; identical interrupted installs can
resume without replacing a different policy. A different existing policy
stops for explicit review. CI runs the installation core and exact positive
and negative sudo listing on **disposable native ARM64**, not on A1.

The reader obtains the expected source and digest from the existing
root-private first-release receipt under the same lock as the old publisher.
No caller-supplied path, SHA, digest or commands are passed to root. It takes
the projected Docker observations and emits only the fixed receipt already
described. The runtime fingerprint covers code and the target's semantic runtime
contract, not the mutable main SHA or unrelated public catalog entries.
The full installed manifest still verifies every installed byte, and the
cloud controller independently validates the current catalog for collisions.
Unrelated game/portal changes do not require reinstallation. Actual installed
sudo scope is rechecked on A1 by the installer; if it is broader than expected,
only the exact newly installed rule is withdrawn. A relevant runtime/security
policy change must be explicitly reviewed. The initial allowlist is intentionally only
Tactics; do not broaden it through workflow arguments.

After **owner approval and actual install receipt**, the ordinary operation
is the owner-authenticated issue dispatcher:

```text
/shadowops staging a1-staging-runtime-control <exact-infra-main-sha>
```

The child admits the owner request before and after the fixed OCI
observation, compares the installed entry and projected policy digest
against trusted checkout bytes, checks the expected exact predecessor
source/digest and catalog, and emits only the bounded successful receipt.
An outdated policy or a changed container blocks; it cannot cause automatic
installation or mutation. Existing first-release custody is not modified.
The previous publisher remains the only writer. A successful observation
still does not prove image provenance, authenticated gameplay or authority
to cut over. **No host deployment or privilege change is performed by this
PR.** The installed read-only scope must be separately authorized; the
existing synthetic-pilot approval does not authorize it.
