# Shadow observation of the existing A1 staging Tactics backend

Companion to [the runtime reconciler design](a1-runtime-reconciler.md). This
is the first practical expand step, not a deployment. Reuses the existing
owner dispatcher, pinned existing A1 identity/plugin gate and serialized OCI
host-operation group. No new host operator, secret, sudo or Docker access.

From the reviewed owner issue, request exactly:

```text
/shadowops staging a1-staging-runtime-observe <current-infra-main-sha>
```

The existing trusted owner/issue/comment admission is rechecked in the child
workflow before and after the observation (exact current main and fresh,
unedited request). PRs run contracts only. An OCI Run Command record is created
on the pinned existing host; it runs a fixed nonprivileged Python script with
no caller inputs and no redirects/proxy. It makes two observations of
`/api/ready` and `/api/release` at the registered Tactics staging loopback port
18083. Exact `tactics-api`, `staging`, boolean true readiness and same reported
source SHA are mandatory; extra/malformed response or mismatch fails closed.
The script does not read host configs, environment, Vault, files, DB or account
records. Only a fixed status and already public source hash may enter logs;
SDK or remote errors are redacted. A successful child must produce both the
canonical observation and exact request/Infra receipt. OCI must report an
explicit integer zero exit status.

**Scope:** the application's self-reported source and local readiness were
observed twice; this is not image attestation, mounted config equality, DB
backup proof, user-session continuity or a production admission. Compare the
source with the existing signed release receipt independently before adopting.
No runtime write, DNS, frontend publication or service restart. Unknown or
outdated results stop; don't blindly reissue, install or modify anything.

## Next: disposable non-root rehearsal on the actual A1

After the capacity probe, the owner can request the fixed, bounded disposable
pilot via the same protected dispatcher issue:

```text
/shadowops staging a1-staging-runtime-pilot <current-infra-main-sha>
```

This is deliberately distinct from the read-only observation. It runs the
26 already-reviewed reconciliation, crash/journal and HTTP/SQLite journey
checks from immutable commit `72fdb3ca5fe5ca4787bf978f9855f3e51e1b9a3e` on the
existing OCI agent as a **non-root** temporary test process. Exact seven files,
size and SHA-256 per file are pinned in `scripts/a1_runtime_pilot_command.py`;
only fixed HTTPS GitHub raw URLs, no redirects/proxy or caller-provided code,
path, token or revision. The script refuses root, non-ARM64, less than 2 GiB
available memory or less than 512 MiB temporary free space. Independent current
capacity observation is still required before dispatch; the on-host bound
rechecks immediately before running. The tests execute with a scrubbed
process environment, per-process address-space 256 MiB, CPU 10 seconds, file
size 2 MiB and file-descriptor 64 limits, plus 40-second process-group timeout.
These are per-process limits, not cgroup aggregate CPU/RAM guarantees. The small
pinned suite uses only disposable filesystem and loopback ephemeral-port
fixtures, not any existing service, real user or data. No Docker socket,
privileged operation, install or persistent policy is touched. Cleanup of the
private temporary directory and absence of a surviving test process group are
required before a success marker; a failed/unknown outcome never authorizes
rerun or an existing service mutation.

The fixture's raw log is not exported. A successful child emits only the fixed
pinned revision, 26 tests, non-root and cleanup flags, and an exact owner/main
request receipt. Failure is redacted. This proves the **local test suite can run
on this ARM64 host**, not a real service deployment, production admission,
ShadowOps ID session, actual game checkpoint rollback or permission to replace
any existing operator. No production changes. After this proof, the next
reviewed step is a minimal, separately authorized runtime adapter with the
existing shared resource lock, admission and verified rollback gates.

## Shadow adoption of Tactics (no cutover)

The first real observed service is enrolled only in the desired/observed
controller. `config/a1-runtime-shadow/tactics-of-matthias.json` anchors the
public signed candidate build [51636717372](https://github.com/evilsysadmin/tactics-of-matthias/actions/runs/51636717372)
(the SHA-pinned candidate and attestation), existing first backend
[51827961739](https://github.com/evilsysadmin/shadowops-infra/actions/runs/51827961739),
and DNS receipt [51830540380](https://github.com/evilsysadmin/shadowops-infra/actions/runs/51830540380).
Its contract hash is canonical JSON of the existing registered-backend descriptor
and the relevant source/Identity/backend/persistence fields of the non-secret
project descriptor; frontend-only changes do not invalidate backend admission.
There is no second mutable runtime config.
It must advance only via reviewed exact release admission, never by polling
moving source main. The old publisher remains the sole writer.

Every successful fixed runtime-observe request now emits an extra
`SHADOWOPS_A1_RUNTIME_SHADOW` result from the **controller**, after the owner
recheck and original host receipt. Expected source matching the self-reported
SHA and catalog contract matching the pinned digest yield
`source-current-shadow`. Different observed source or locally changed catalog
contract yields a nonzero, explicit `source-drift` / `contract-drift` result;
malformed observation fails closed. All results say `mutation_authorized=false`,
`writes=0`, observed image attestation, mounted host contract and authenticated
gameplay not verified. This is not a live service migration or an adoption of
an image solely from its self-report. No new host code, deploy path, permission,
token or provider mutation is introduced; production remains excluded.

## Rootless readiness metadata (no execution or socket connection)

The already owner-admitted runtime-observe command also reports finite
metadata for the current unprivileged OCI operator. It checks system runtime
and uid-map binary presence, the kernel user-namespace limit, and ownership,
type and directory safety of conventional per-user Docker/Podman sockets.
The controller validates both lines before emitting either. It never connects
to a socket, starts a runtime, reads configuration or credentials, inspects
the privileged Docker socket, changes groups or writes to the filesystem.

`owned-socket-observed` is only evidence that an unprivileged socket-shaped
endpoint exists, not proof of a functioning rootless daemon or correct
isolation. `tools-only`, `not-observed`, and `unverified` likewise cannot
authorize execution. The original Tactics shadow receipt and publisher are
unchanged. The signed fixture pair must still be admitted by a separate
reviewed, bounded executor before any real host container is started.

## Owner-admitted signed rootless fixture pilot

The isolated executor is pinned to protected Infra merge
`eeabe0628d03ba92098ad66469aa71daf5027dce`. The finite owner command
`/shadowops staging a1-staging-runtime-rootless <current Infra main SHA>`
on the existing owner issue accepts no image, service, URL or arguments.
The child checks the fresh original owner request and exact protected main
before and after the OCI operation. The inline command is below 4 KiB,
fetches exactly four reviewed files from the pinned revision, checks byte
length and SHA-256, and invokes the script non-root with no ambient
credentials. The isolated user unit's own resource deadline is 240 seconds;
the OCI command deadline is 340 seconds.

Only an exact success marker with rollback, preserved fixture checkpoint,
actual cgroup limits and cleanup verified can emit the owner-bound receipt.
A known finite refusal (e.g. unavailable user manager, missing delegation,
insufficient resources, signature or daemon preflight failure) is a failed
job, not an instruction to retry or change the host. Unknown or partial
stdout is never passed through. Production, live games, existing Docker,
Vault, DNS and Identity remain untouched.

## Dedicated non-login bootstrap (installation not automatic)

The actual one-shot OCI pilot returned `user-manager-unavailable` before
starting its daemon or changing existing workloads. Do not enable a user
manager for `ocarun`, grant it Docker-group membership or give it a root
installer. The approved next experiment is **synthetic only**.

The one-time reviewed root bootstrap creates a dedicated locked account
`shadowops-runtime` with its own 0700 home, no supplementary groups, a
non-login shell and nonoverlapping standard subordinate UID/GID allocations.
Only this account gets a persistent systemd user manager. Its dedicated
user slice is capped at 1536 MiB, 60% of one CPU and 192 tasks; the existing
inner pilot independently enforces 1 GiB, 50%, 128 tasks and a 240s deadline.
The dedicated pilot uses Podman locally, with no Docker daemon or socket. No production service,
existing account, package installation, shared Docker socket, tunnel, Vault
or database is modified.

Root must explicitly install the exact reviewed protected-main revision using
`host/install-a1-runtime-pilot.sh <sha>` from the existing trusted
`/opt/shadowops-infra` checkout. It verifies repo/source bytes, five pinned synthetic modules and four public fixture signature/manifest files, safe paths and tools, account isolation, systemd
limits and user bus before installing a single exact no-argument sudo rule.
It refuses unknown accounts, mismatched files or partial state that lacks the
root custody marker. Exact same-revision repetition is allowed only with
matching account UID and installed bytes; no automatic adoption or policy
replacement. Stop and inspect any failure, including partial setup. The only
new dispatcher-side admissible entry is:

```sh
sudo -n -u shadowops-runtime -- /usr/local/sbin/shadowops-a1-runtime-pilot
```

This is **not** a root command; it has no caller arguments or environment
overrides, uses root-owned pinned code, a private lock and ten-minute
cooldown, and permits only the synthetic signed fixture pair. It does not
grant access to systemd as root or to a persistent Docker socket. The
owner dispatcher uses a separate exact-main operation, with no arbitrary
command or arguments:

```text
/shadowops staging a1-staging-runtime-dedicated <current Infra main SHA>
```

The operation checks the original owner request before and after the OCI
call; it verifies the root-owned wrapper SHA-256 before executing the fixed
non-root command. It never falls back to the original OCI-user pilot.
No actual call before a verified bootstrap receipt. No game migration or production
authorization follows from installation or successful synthetic testing.

If installation fails before delegation, do not rerun blindly: examine
the dedicated account, marker, user slice, linger and installed files. If
the owner decides to abandon this experiment, first remove only the above
dedicated sudoers rule, stop the dedicated user's manager and disable its
linger, then review the dedicated account/home and exact installed files
before removal. Never remove an existing game, Vault, or shared service.
A disposable synthetic pilot receipt is required before any proposed
expand-and-contract cutover.

## Podman alternative: native Ubuntu ARM64 proof before touching A1

The first dedicated bootstrap stopped before creating an account: A1 ships
Ubuntu Noble `docker.io` 29.1.3, which lacks `dockerd-rootless.sh`; Docker CE
extras are not in its configured repositories. Do not mix the Docker CE and
Ubuntu package ecosystems or replace the existing engine. The reviewed APT
simulation for Noble's Podman 4.9.3 showed five additions, no upgrades or
removals. The new pilot is tested on disposable GitHub ARM64 first and uses
the same two exact signed synthetic fixture digests, no runtime GitHub
credentials, no daemon socket or shared image storage. The first lab proved this on disposable ARM64 without changing A1. The
reviewed bootstrap now installs the exact proven Podman script and four public
metadata files; the dedicated dispatcher verifies the new installed entry SHA.
The original OCI-user Docker pilot remains separate and unchanged.

The synthetic runner uses a dedicated non-login user with a bounded user
slice, private VFS graph/run roots and explicit local rootless Podman.
Resources are checked at the actual process cgroup: memory, tasks, CPU and
ancestry under the dedicated user slice. Failed limits never authorize a
rollout; cleanup removes only the owned fixture, then verifies empty private
volume/container/image lists. A failed operation retains its private directory
for inspection rather than claiming successful cleanup. No host files, live
users, real game checkpoints, service or production resource are involved.

The public OCI test pair's manifest and Sigstore bundle bytes are checked into
`tests/fixtures/a1-runtime-attestation/` from public GHCR referrers. These are
only signed synthetic build metadata; no private artifact or credentials.
Each byte digest is pinned; the local manifest hash must equal the exact
published subject digest. Fresh TUF-verified Sigstore roots and local
`gh attestation verify --bundle --custom-trusted-root` verify the subject
without authenticating to GitHub. Repository/owner numeric IDs, workflow,
source revision and predicate remain mandatory; the pulled image separately
must carry the same registry digest and expected labels. No verification
downgrade or token supplied to the dedicated user.

The hosted follow-up tests the actual root-owned installed library, the
exact sudoers rule (positive command; negative shell and extra argument),
and the same fixed OCI command executed as a disposable `ocarun` user.
Only after those checks pass should the owner perform the one-time A1
bootstrap at an exact protected main revision. It now requires the native
Podman 4.9.3 Ubuntu package, not the missing Docker rootless launcher.
Finite bootstrap phases identify source, dependencies, account, installed
files, user manager, and exact sudo policy. No package is installed by the
bootstrap itself.

## Tactics: authenticated real-image rehearsal (CI only)

Two actual signed Tactics candidates were identified: `f2ba66b` and
`c8b826d`. The previous `f2ba66b` lacks the private edge-to-origin HMAC
introduced in the current API. It is not an admissible rollback predecessor.
The first protected publication still owns its exact `c8b826d` source, so do
not move game main merely to manufacture a second release.

The next audit rehearsal verifies the actual signed public `c8b826d` manifest
digest and bundle (public build metadata, no credentials) using the same
tokenless verification pattern as the A1 fixture. It runs the actual native
package through rootless Podman and checks that no-credential startup fails.
The lab creates a distinct local candidate image derived from the exact same
signed baseline (label only, no binary or security changes). It then runs
the actual compiled Tactics binary against a disposable Mongo with TLS and
SCRAM, a synthetic Ed25519 JWT/freshness authority, and fixed DNS answers
in an isolated loopback-only network. No production trust or data is used.
The same synthetic authenticated session creates a campaign, writes a
server-confirmed checkpoint, reads in B, observes an injected freshness
failure, rolls back to A, and resumes the checkpoint. Cross-account denial
and unsigned-origin rejection are required. No real game cutover proof is
claimed: the lab candidate has the same binary and the Identity is synthetic;
a distinct admitted secure revision and authenticated staging proof remain
required before a real game is migrated.
