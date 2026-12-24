# ShadowOps production rollout — evidence and gates

Status: inventory and plan only. No production mutation or publication authorized by this document.

## Public inventory — 2026-12-24, 08:45 UTC

Infra reviewed revision: `be5ddcebf08f880aa2b4115442027e7503556449`. Unauthenticated HTTPS GETs to the canonical existing host or **candidate** production name (no cookies, credentials or redirects); Cloudflare DNS-over-HTTPS A/AAAA/CNAME checks. An HTTP shell is not authenticated gameplay; a DNS answer is not provider ownership. Empty DNS answers on candidate names may be empty non-terminals because staging hostnames exist below them. A proxy 503 without DNS is not evidence that an origin is deployed or unhealthy.

| Catalog entry | Production host or candidate | DNS / unauthenticated observation | Release state |
|---|---|---|---|
| Universe portal | shadowops.dpdns.org | A records; root 200, release.json 200 (environment production) | Legacy public portal; not protected |
| ShadowOps ID | id.shadowops.dpdns.org | NXDOMAIN (A/AAAA/CNAME); HTTP probe 503 | Not publicly ready |
| Chess Studio | chess-studio.shadowops.dpdns.org | A records; root and release.json 200 | Existing frontend; real login and gameplay not tested |
| Chronicles of Matthias | chronicles.shadowops.dpdns.org | A records; root and release.json 200 | Existing frontend; retain release train and legacy access |
| Matthias Bridge Squad | bridgesquad.shadowops.dpdns.org | A records; root and release.json 401 | Existing deny-guest shell; authenticated play unverified |
| Star Adventures | staradvs.shadowops.dpdns.org | no A/AAAA/CNAME answer; HTTP probe 503 | Candidate name only |
| Tactical ShadowOps | tactical.shadowops.dpdns.org | no A/AAAA/CNAME answer; HTTP probe 503 | Candidate name only |
| Football of Matthias | football.shadowops.dpdns.org | no A/AAAA/CNAME answer; HTTP probe 503 | Candidate name only |
| Pawn Action | pawnaction.shadowops.dpdns.org | no A/AAAA/CNAME answer; HTTP probe 503 | Candidate name only |
| Billiards of Matthias | snooker.shadowops.dpdns.org | no A/AAAA/CNAME answer; HTTP probe 503 | Candidate name only |
| Tactics of Matthias | tactics.shadowops.dpdns.org | no A/AAAA/CNAME answer; HTTP probe 503 | Candidate name only; standalone runtime not yet playable even in staging |
| ShadowOps: Black Protocol | blackprotocol.shadowops.dpdns.org | no A/AAAA/CNAME answer; HTTP probe 503 | Candidate name only |

Neither provider ownership nor historical aliases have been inventoried. No account data was queried. Existing public frontend shells do not imply public access to protected game or save APIs.

Independent corroboration: [Bridge production Identity public readiness, run 51375628872](https://github.com/evilsysadmin/shadowops-infra/actions/runs/51375628872) emitted `service=unavailable jwks=unavailable login=unavailable public_surface=not-ready`; its successful workflow is an observation, **not** a ready IdP. [Chronicles production audit 51372702289](https://github.com/evilsysadmin/shadowops-infra/actions/runs/51372702289) external readiness and signed release job passed, but the scheduled train-trigger check failed; keep that separate from this rollout.

## Prioritized blockers

1. **P0: independent production Identity.** The current [platform contract](../config/identity/platform-contract.json) documents isolated environments, and only four production audiences (including CKA preview and Bridge). Universe portal is not registered. Existing production [operator chain](identity-production-makefile.md) is not proof of running infrastructure. Establish host capacity/isolation and current non-sensitive readiness first. Reuse reviewed Mongo TLS/replica, encrypted backup and restore, image-by-digest, loopback origin, dedicated production tunnel and native account operators. No reuse of staging DB, keys, cookies, accounts, credentials or invitation code. Keep staging and legacy production services intact. No DNS attachment before live origin proof.
2. **P0: protect the landing.** Existing [root release](portal-root.md) promotes an older **public** static catalog. Do not execute it unchanged for the protected root. Separate production audience/issuer and a protected-to-protected or carefully reversible initial cutover. Reuse tested staging UI and art, not staging URLs or credentials. Verify provider ownership, prior canonical bytes/deployment, aliases, redirect/cookie isolation, anonymous denial of HTML/assets/manifest and real authenticated navigation/log out before switching. Do not create a public candidate or use DNS as an auth gate.
3. **P1: games, one by one.** Existing Chess/Chronicles remain on their current live paths until app-specific same-environment parity and save continuity are proved. Bridge is a first production-native pilot because its DNS and fail-closed shell already exist; do not unlock without prod Identity service proof, exact release, real login/logout/renewal/revocation and alias closure. No broad write authority. After Bridge, select one lightweight staging-proven game and validate real production rollback then extend only one reviewed adapter at a time. Godot games require separate private R2 delivery, not public Pages files. Backends and persistence are independent per app; require resource/dependency and backup inventory. No link in the production catalog until that game's exact production receipt and authenticated play have been checked. Tactics remains in development.
4. **P1: operator toil.** Generalize existing proven fixed-operation dispatcher patterns only after reviewing production authorization and credential custody. Production protected environments, exact SHAs, signed artifacts, strict allowed operations, dedicated serialization and dry-run by default; no arbitrary shell, cross-environment secrets or workflow dispatch based on untrusted issue authors. No automatic production promotion or bypass of reviewers. Preserve current trains. Reconcile ambiguous provider writes by readback, not repeat.

## Release checklist

- Read-only ownership, capacity and dependency inventory (A1 resource headroom, storage, network isolation and backups); report blocked unknowns without revealing credentials.
- Reviewed production Identity bootstrap/restore test; independent signed image proof, exact TLS/JWKS, production-only audience/issuer and cross-environment denial; native synthetic account lifecycle and confirmed revocation.
- Dedicated production DNS/Cloudflare private origin inventory; exact current/previous deployment and safe rollback evidence; explicit scoped production change review.
- Protected landing code and CI; offline mocked publication/rollback/guest/ordinary user tests. Only live authenticated browser receipt proves a player-facing rollout.
- For each catalog entry: exact source and artifact, required CI, isolated persistence, canonical host and audience, guest/alias denial, login/play/save/logout and rollback, then catalog link. Preserve existing DNS/traffic unless explicitly approved for that cutover. Track staging rollback audit separately; no expansion of staging migrations while that audit is blocked.

The next reversible engineering increment is a consolidated read-only production host/Identity readiness report using the existing least-privilege operator contracts (not another secret or generic command runner), followed by an offline protected production catalog/landing candidate only when the production Identity admission path is reviewed.

## Dedicated A1 candidate, before considering shared-host production

Read-only tenancy inventory [run 51560401393](https://github.com/evilsysadmin/shadowops-infra/actions/runs/51560401393)
observed three active compartments, 1 OCPU, 6 GB memory and 50 GB boot/block
storage already consumed (no dedicated CKA runner). The adopted shared-host
[capacity receipt](https://github.com/evilsysadmin/shadowops-infra/actions/runs/51560463675)
reported 1 online CPU, 3907 MiB available RAM and 17199 MiB free root/conventional
Docker disk. The conservative [Always Free envelope](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm)
permits arithmetic projection of one more VM.Standard.A1.Flex with 1 OCPU,
6 GB and a 50 GB boot volume (2 OCPU / 12 GB / 100 GB combined). This is
not an allocation, a physical availability claim or a verified cost quote.
The shared CKA lab is the selected topology; the older dedicated-runner
projection is not a second VM allocation entitlement.

**Preferred candidate:** a separate production host, not a rescale or move of
  the adopted A1. Check real current limits and placement before choosing it.
The fixed owner-only planning probe uses the existing OCI credential, complete
home-region inventory, and each Frankfurt AD's root-compartment A1 OCPU and
memory availability. Only if free-envelope and root quota observations fit
does it request one [Compute capacity report](https://docs.oracle.com/en-us/iaas/tools/python/latest/api/core/models/oci.core.models.ComputeCapacityReport.html)
for precisely 1 OCPU / 6 GB in that AD. The report API generates a point-in-time
observation, not a reservation or launch; errors/denials/malformed responses
are unknown and no IAM permission is added. There is no host command,
instance allocation, resize, deletion, network or DNS mutation. AD names and
provider identifiers are redacted; a report is never approval or launch
guarantee. No automatic retry of the report API.

```
/shadowops staging a1-production-candidate <exact current Infra main SHA>
```

The staging owner issue is only the existing authenticated transport for this
read-only production **planning** operation. Require the exact correlated
`SHADOWOPS_PRODUCTION_HOST_CANDIDATE_RECEIPT` as well as validated report.
A successful Actions run is an observation, even if every AD is unknown or
unavailable. The root quota is not the eventual production compartment quota.
Actual physical headroom can change between report and launch.

The report also records the exact available OCPU/memory values returned by
the root Limits API, and the finite provider status enum(s) and coverage
scope from the capacity response. Quota values across ADs need not be
additive; the independent tenancy inventory and free envelope remain the
conservative bound. `OUT_OF_HOST_CAPACITY` means the requested shape has
no available host capacity in the observed scope; `HARDWARE_NOT_SUPPORTED`
means that shape configuration is unsupported, not necessarily a busy
region. Neither says that every hardware class or billing plan is out of
capacity. A partial negative response, a denial or malformed data is
unknown, never exhausted capacity. Raw provider identifiers, responses,
host counts and exception details stay redacted.

### Proposed isolation and cost gates

- No creation until owner-approved shape, image, cost envelope, region,
  target compartment, VCN/subnet, security groups, routing and separate
  host identity have been inventoried. Verify Free Tier-eligible ARM64
  image, billing/account eligibility, actual boot and backup storage totals,
  subnet egress/IP/gateway costs, VCN limits and current compartment quotas.
  No paid fallback, resizing, app migration or capacity reservation.
- Prefer separate production compartment and private network/path with
  deny-by-default ingress, a narrowly scoped outbound-only tunnel and no
  public SSH or Mongo port. Verify route/NSG separation from the shared A1,
  least-privilege instance principal, no shared staging keys/DB/Vault or
  generic remote-root authority. If a distinct VCN is not available in
  the free envelope, review isolated subnet/NSG and route constraints
  explicitly rather than silently relaxing them.
- Budget initially for Identity only: Mongo 768 MiB + origin 512 MiB +
  tunnel 128 MiB plus system overhead, disk/backup and growth. The existing
  Compose limits Mongo to 0.75 CPU and tunnel to 0.25 CPU; the origin has
  no CPU cap, so they may contend on *one* CPU even on a separate host.
  Define measured CPU/IO, login/refresh latency and backup impact gates
  before adding app backends. Mongo here remains single-member replica
  set for transactions, not HA. Off-host independently recoverable backup
  and a restore rehearsal remain mandatory.
- Reuse the production Mongo/start, PKI, origin and tunnel contracts on
  the newly verified dedicated host, not the existing staging SSH target.
  Their current manual root/TTY confirmations are deliberate safety
  gates; do not repoint the shared host wrapper or automate arbitrary
  root shell. First install only reviewed fixed production operators and
  signed source, with separate production approval, exact host identity
  and independent credentials/custody. Verify restore, TLS/JWKS,
  synthetic account/session isolation and revocation before DNS/portal.
- If all ADs are unavailable, missing or denied, keep the production
  candidate blocked rather than trying launch repeatedly. The fallback
  is a *separate* shared-host review (historical CPU load and IO, real
  cgroup/port/network isolation, and load/rollback evidence), not an
  automatic move to the adopted host. Existing Chess/Chronicles and
  staging remain untouched.

Only after host authorization and live production Identity proof should the
protected portal and Bridge pilot proceed. No new game backend, link or
publication is implied by candidate availability.

### Shared A1 historical load (read-only fallback)

On 24 December the [actual capacity observation](https://github.com/evilsysadmin/shadowops-infra/actions/runs/51582169437)
found the root quota fits but no physical A1 capacity for that shape in any of
Frankfurt's three ADs. This is point-in-time evidence, not a permanent quota
failure. Continue occasional placement observation rather than repeated launch.

Use the existing pinned host's [OCI compute-agent metrics](https://docs.oracle.com/en-us/iaas/Content/Compute/References/computemetrics.htm)
and the existing reviewed owner dispatch (no SSH, Run Command, host installs,
plugin enabling, new credentials or IAM grants):

```
/shadowops staging a1-production-load <exact current Infra main SHA>
```

The observation uses five fixed Monitoring summarization requests with 5-minute
resolution, ending at least ten minutes before the request. Both 24-hour and
7-day windows come from the same observation. CPU mean and sampled maximum
give separate series; the report includes coverage, mean, p95, peak and the
number of observed 5-minute mean CPU intervals at or above 80% and 95%.
System load maximum is a separate process-count series, not CPU percentage.
Approximate read/write operations per second are differences of consecutive
5-minute counter samples divided by 300; a gap or observed negative counter
transition is excluded, never converted to zero. Counter resets that recover
within a bucket may be undetectable. Disk activity alone does not establish
IOPS saturation, latency or storage entitlement.

Missing, invalid or denied series have no numeric summary, and coverage is
explicit for partial series (missing data is not idle CPU). There is no
production admission based on this evidence, nor automatic shared deployment.
A representative complete load history still needs isolated production
cgroup/IO/latency/backup and rollback validation before deploying to the shared
one-CPU A1. Capture the correlated `SHADOWOPS_A1_LOAD_RECEIPT` and exact
observation, not just the Actions job conclusion. Never widen permissions
or activate monitoring plugins to turn unavailable metrics into a passing gate.

### Bounded Identity latency rehearsal before shared-host deployment

The [seven-day shared A1 observation](https://github.com/evilsysadmin/shadowops-infra/actions/runs/51589464012)
contained all 2,016 five-minute buckets: mean CPU 15.3%, p95 of five-minute
means 16.4%, largest five-minute mean 37.6%, and no five-minute mean above
80%. Individual samples reached 100%. This supports testing a shared-host
candidate, not placing production workloads there by default.

The disposable CI capacity rehearsal uses a native ARM64 GitHub-hosted runner
(not the live host and not a performance-equivalent A1). It reuses the actual
production Mongo RBAC and TLS fixture and compiles the real Go production
handler before timing. On one selected logical CPU, Mongo is constrained to
0.75 CPU/768 MiB; the test process runs with a proposed 0.60 CPU/512 MiB cap,
one Go P, no swap, and checks its actual cgroup. The second phase adds a
separate 0.20 CPU synthetic runner-only contention container, removed on exit.
No production config, runtime Compose limits or remote credentials are changed.

Each phase provisions two disposable accounts outside the measured requests.
Eight real loopback TLS login/token-exchange/logout cycles (four waves of two)
exercise the production cookie and KDF throttle, session store, scoped token
issuer and revocation without bypassing admission or exceeding the per-peer
login limit. A revoked cookie must fail. Report errors and per-operation
nearest-rank p50/p95/maximum for successful cycles along with cgroup counters;
at eight samples the p95 is effectively the maximum. These are small-sample
latency observations, not an SLO/capacity guarantee, browser-rendering
benchmark or live network/tunnel measurement. The existing independent
x86 race, least-privilege and role-drift proof remains intact.

Any failed cycle or inability to enforce the resource envelope blocks this
rehearsal. Before any real shared-host pilot require an explicit resource
review, separate production identities/keys/storage, backup and rollback, and
a staging continuity measurement; never aim this fixture at the live host.

The original two phases are retained as a comparison. The third,
`shared_pilot`, tests a **tighter candidate envelope**: 0.25 CPU Mongo /
768 MiB and 0.20 CPU Identity / 512 MiB, plus 0.40 CPU synthetic background
load representing approximately the largest observed five-minute CPU mean.
A future tunnel budget of 0.10 CPU is reserved in the proposed arithmetic
(0.55 CPU nominal sum, leaving 0.45 CPU); a tunnel is not run in this
fixture. Before the third phase, restart the same disposable Mongo replica
under the tighter cap while background load runs; require authenticated
primary recovery within 60 seconds and verify actual Mongo cgroup limits.
Record restart time, live service startup time and resource counters.
The existing eight cycles must all succeed with login maximum at most
2 seconds and exchange/logout at most 1 second for review. These are
conservative fixture thresholds, not a promised live SLO. No real host
or Compose configuration is changed. Startup from a fresh production
volume, sustained demand, burst contention, disk latency, tunnel and
backup effects still require a separately approved isolated live pilot.
