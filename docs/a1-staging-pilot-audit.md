# Registered staging release: live pilot audit

**2 January 2027 — Tactical staging: PASS. Fleet expansion: HOLD.**
This is evidence of three distinct live API-only registered deployments, including
one fully resumed automatic train, not of a
production migration, general fleet admission or writable player cloud saves.
The previous front-end delivery path and staging Identity remain protected.

## Actual receipts

All timestamps below are UTC. References point to public bounded workflow
receipts; no account details, secret values, object names or backup bytes are
included.

| Gate | Actual evidence |
|---|---|
| Installed signed policy | [52822086250](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52822086250) committed; [52822616270](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52822616270) independently confirmed. Wrapper, dependency and sudo boundaries unchanged. |
| Predecessor and custody | [52823217813](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52823217813), 19:30:57: exact predecessor, private OCI custody and effective DB-only reader verified, no existing local backup. |
| Before-switch witness | [52824770899](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52824770899), 19:36: session/unchanged checkpoint, PUT denied and logout verified; signer succeeded. |
| Free Tier budget | [52825132150](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52825132150), 19:38: current Free Tier with no upgrade, <1 GiB reported storage and bounded closed-day request report. This is not a complete realtime month usage claim. |
| Apply outcome and recovery | [52825451694](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52825451694) returned an ambiguous host outcome at 19:44; [52826433378](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52826433378) independently found the durable intent awaiting verification at 19:49. No second apply, new backup, or blind rollback was issued. |
| Exact candidate and after-switch witness | [52827337092](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52827337092) verified live candidate source `f5013f02` and signed digest; [52828006130](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52828006130), 19:55, verified unchanged checkpoint, PUT denied, logout, and signed successful journey. |
| Terminal state | [52828369525](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52828369525), 20:01:50: committed; [52829341087](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52829341087), 20:05:22: active null, Tactical committed, Tactics not migrated. |
| Durable encrypted custody | [52831707776](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52831707776), 20:17:39: occupied-one-exact, private/policy exact, below dedicated cap, no new writes. The installed admission required authenticated encrypted readback and matching isolated restore before switch. The inventory independently confirms one bounded registered archive; it does not read object content. |
| Same descriptor after Infra-only change | [52832147255](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52832147255), 20:21:57: already-committed, writes=0, deployment_authorized=false. No root review, backup or API mutation. |

The initial control-plane receipt was ambiguous even though the host had
advanced. Recovering from the journal, rather than relaunching the command,
was the correct path. The before/after authenticated witness was on the same
protected front-end release (`66ee711`); ordinary front-end changes did not
require rebuilding an unchanged API candidate. No production service was
changed and no player save write was enabled.

## Second distinct live release (31 December)

| Gate | Actual evidence |
|---|---|
| Signed candidate | Tactical API [52926256229](https://github.com/evilsysadmin/tactical-shadowops/actions/runs/52926256229) signed source `9cf74248`, image `sha256:49c9d33b83c1095fa0b4601239860b8843e69df7972c4def26a4f900a4588174`. The updated installed root policy was independently confirmed by [52951268871](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52951268871). |
| Second preflight | [52954110350](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52954110350), 11:18:43: predecessor exact, effective read-only DB credential and custody verified; no local checkpoint, cached restore image, zero writes. |
| Real frontend concurrency | Three attempts ([52957672801](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52957672801), [52960325624](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52960325624), [52962032420](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52962032420)) stopped without mutation as protected source advanced. #1461 admits independently verified protected backend-equivalent descendant frontend publications. The [52964923916](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52964923916) selector and challenge then passed, but the reusable browser received empty environment secrets; #1462 corrected explicit forwarding of only the two existing staging synthetic credentials. |
| Before-switch witness and budget | [52967766729](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52967766729): credential-presence, synthetic read-only session/checkpoint/PUT denial and logout passed at 13:04:16; signer passed at 13:04:43; budget observed at 13:05:43, signed at 13:05. Existing encrypted custody remained bounded (24 MiB/256 MiB/8 days); the accounting report is closed-day, not complete realtime usage. |
| Actual apply and recovery | The same train submitted apply once. At 13:11:13 the provider outcome was ambiguous. Independent recovery status at 13:14:26 showed active awaiting-verification; the protected selector passed at 13:14:46. No duplicate apply or backup. The subsequent challenge was skipped because GitHub's implicit ancestor success condition propagated. The operator recovered the existing transaction through the direct admitted control path, without SSH or any fresh owner approval. |
| After-switch witness | [52971438869](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52971438869) bound exact new image and protected source `aabce9846`, 13:18:15. [52971947768](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52971947768) verified the authenticated checkpoint/PUT denial/logout at 13:21:17 and signed at 13:21:44. |
| Terminal state | [52972298547](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52972298547), 13:26:45: committed. [52973136030](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52973136030) status at 13:29:40: active null, Tactical committed, Tactics not migrated, writes=0; exact plan at 13:34:34: already-committed, deployment_authorized=false, writes=0. |

The admitted host switch requires snapshot/restore and encrypted custody before
changing the gate. Independent [52976449102](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52976449102), 13:53:00, verified `occupied-multiple-exact`, private policy exact, below dedicated cap, reported storage under 1 GiB and closed-day request meter under 25k, with zero writes or allocation. It did not verify complete current-month usage or the instance-principal access independently; the signed budget and host custody gate did that bounded check separately. Only bounded metadata was inspected; no object names or backup contents were published. The second release took about
36 minutes from train submission to committed (not measured downtime), including
manual *agent orchestration* of the final three GitHub requests. Zero human
approvals or SSH were needed for this routine release. Authorization remains
scoped to Tactical staging and the bounded encrypted backup policy; this is
not evidence of an unconditional unattended train, a live rollback, or writable
player saves.

## Third distinct live release (2 January): actual unattended recovery

The 1 January attempt [53119343676](https://github.com/evilsysadmin/shadowops-infra/actions/runs/53119343676) stopped before mutation at the closed-day accounting gate: the new UTC month had no complete day. No assumption of zero usage or policy relaxation was made. During the wait, the previous candidate exceeded the fixed lineage bound; Tactical #1246 renews signed candidates before that bound, and Infra #1476 refreshed only the uncommitted generation-four descriptor. [53197213808](https://github.com/evilsysadmin/tactical-shadowops/actions/runs/53197213808) signed source `680bae881e996db1b94e1b50fa2e3ec158d46638`, image `sha256:390fcd85375c72d973b38e7b3e878ade6bfdbf5c1a2c21a0c4f559eb6eda9b59`; [53204350244](https://github.com/evilsysadmin/shadowops-infra/actions/runs/53204350244) attested the exact renewed desire. The installed policy was independently confirmed in [53118405482](https://github.com/evilsysadmin/shadowops-infra/actions/runs/53118405482) after the separately reviewed verifier change. No further root review was needed for this data-only renewal. [53210491691](https://github.com/evilsysadmin/tactical-shadowops/actions/runs/53210491691) and [53215730620](https://github.com/evilsysadmin/tactical-shadowops/actions/runs/53215730620) demonstrated fresh candidate reuse and skipped native image/signing jobs on unchanged backend inputs. The threshold renewal logic is tested; these two live skips are not a live threshold-crossing test.

| Gate | Actual evidence |
|---|---|
| New month read-only inventory | [53221571973](https://github.com/evilsysadmin/shadowops-infra/actions/runs/53221571973/job/164813355337), 00:16:53: Free Tier/no upgrade, occupied-multiple-exact, private/policy exact, below dedicated cap, under 1 GiB reported storage and closed-day request meter under 25k. No allocation or writes; not complete realtime usage or instance-principal proof. |
| One admitted automatic train | [53221817989](https://github.com/evilsysadmin/shadowops-infra/actions/runs/53221817989), attempt 1, exact generation-three predecessor `9cf74248` and generation-four candidate `680bae88`, protected frontend `44d5d5ea` verified by [53216509319](https://github.com/evilsysadmin/shadowops-infra/actions/runs/53216509319). Plan at 00:26:41 verified custody, effective reader, cached restore image, zero writes. Before-switch browser at 00:31:42 verified same checkpoint, PUT denied and logout 204; budget observed and signed by 00:33:38. |
| Actual ambiguous apply and resumed control | [Apply](https://github.com/evilsysadmin/shadowops-infra/actions/runs/53221817989/job/164819804808), 00:39:36: accepted command, `REGISTERED_TRAIN_RECONCILIATION_REQUIRED reason=host-outcome-unverified-inspect mutation_verified=false`. The train itself [reconciled durable status](https://github.com/evilsysadmin/shadowops-infra/actions/runs/53221817989/job/164821938862) at 00:41:41, active awaiting-verification; no replay, second backup or direct recovery request. The installed gate requires authenticated encrypted backup readback and matching isolated restore before switching. |
| After-switch witness and final commit | [Browser](https://github.com/evilsysadmin/shadowops-infra/actions/runs/53221817989/job/164824551212) 00:47:45: same checkpoint, PUT denied, logout 204, writes=0. [Settle](https://github.com/evilsysadmin/shadowops-infra/actions/runs/53221817989/job/164825102988) 00:50:18: committed; [final status](https://github.com/evilsysadmin/shadowops-infra/actions/runs/53221817989/job/164825875063) 00:54:19: active null, Tactical committed, Tactics not migrated, writes=0. [Final plan](https://github.com/evilsysadmin/shadowops-infra/actions/runs/53221817989/job/164827309649) 00:58:06: already-committed, deployment_authorized=false, writes=0. [Report](https://github.com/evilsysadmin/shadowops-infra/actions/runs/53221817989/job/164828518289) 00:58:12: `REGISTERED_TRAIN_RELEASE_OK phase=committed verified=true`. |

No SSH, manual approval or agent-issued intermediate control requests after the single owner dispatch. The measured wall time from dispatch to terminal verification was about 41 minutes (not service downtime). The rollback branch was skipped because the exact candidate was healthy; this is actual live recovery to commit, not live rollback, two live competing backend lanes, or writable player-save evidence.

## Stability and scale assessment

- **Publication and recovery — real PASS.** Native ARM64 fixture tests also
  cover controlled API-only switch and isolated rollback ([52451732511](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52451732511): common operator, unchanged tunnel, verified durable journal/checkpoint). Independently, the [52263547525](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52263547525) dedicated A1 ARM64 rootless pilot on 28 December 09:15:58 verified two signed synthetic images, rollback, preserved fixture checkpoint, resource limits, cleanup, and unchanged existing services (`staging_admission=false`). This is real host evidence for isolated synthetic rollback, and real native-container evidence for the common operator; neither is a live rollback of a healthy Tactical game. Do not equate them.
- **Idempotency — real PASS across three distinct committed releases.**
  The third train independently returned already-committed with zero writes and
  no second apply after an ambiguous host response. Ambiguous apply was not replayed, the independent inventory confirms multiple bounded registered archives, and the journal reached terminal state. A repeat actual plan on new Infra main `1e49849` returned
  already-committed with zero writes. The second distinct release reached
  committed without repeating apply; exact post-release plan independently returned already-committed and zero
  writes. On updated host-control orchestration, real release-mode [52974898536](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52974898536), 13:50:10, emitted `REGISTERED_TRAIN_RELEASE_OK phase=already-committed writes=0`; all backup, apply and authentication mutation-path jobs were skipped.
- **Concurrency — partial.** Protected front-end deliveries and unrelated
  CI can proceed without the backend operator writing them. Native tests
  cover crash/lock/recovery and two queued generations. Two live backend
  mutation intents competing for the adopted A1 remain unproven. Actual
  frontend churn and phase-local protected source selection have now been
  exercised. On the adopted ARM64 host, [52386430192](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52386430192), 28 December 21:13:38 UTC, ran six hash-pinned shared-gate tests as a nonroot temporary fixture: independent processes contended for the same kernel lock, SIGKILL in prepared/applying retained the intent, no blind replay or cross-lane settlement, exact predecessor recovery followed by successful second-lane commit; cleanup and existing services unchanged. This is real host concurrency rehearsal, not two competing live game backend deployments. Keep the narrow existing host guard, not a global Git or manual release lock.
- **Toil — routine Tactical release PASS; fleet onboarding remains partial.**
  On 2 January, all final recovery and verification stages completed inside a
  single admitted train without human/agent intervention after dispatch. The
  older sequence below describes the earlier pilot, not the current requirement. The final root repair was installed only
  once after its independent review; plan, challenge, browser evidence,
  budget, apply, status, challenge, browser evidence and settle were
  delegated through GitHub without SSH or any subsequent review. They
  required individual requests by the controller. After prerequisites
  passed, the actual release took about 31 minutes to commit, chiefly
  orchestration/agent waiting and recovery, not a measured game downtime.
  The second release needed no additional human approval, but the recovery
  chain still required agent orchestration after a skipped GitHub job.
- **Capacity and ongoing custody — partial.** The fixed storage envelope
  is 24 MiB per encrypted archive, 256 MiB dedicated, eight-day minimum
  retention and exact occupied inventory (PR #1453). Retention is not an
  expiration policy. Future releases must stop safely at the cap; do not
  add automatic deletion until its independent policy is reviewed.

## Prioritized blockers before enrolling another game

1. **P0: one resumable automatic Tactical train — PASS for live commit recovery.** Submit one exact admitted lane,
   transaction, Infra SHA and already published frontend. The controller
   uses the existing fixed plan / auth / budget / apply / status / settle
   verbs and protected signer identities. Read-only status reconciles
   ambiguous outcomes; never reissue apply after an unknown result. A
   terminal transaction is a no-op. No provider credentials in the
   coordinator, no generic shell, no root approval for routine releases.
   Root-code/perimeter changes still require separately authorized review.
   The 2 January actual train proved recovery after ambiguous apply without
   inherited skipped jobs; a terminal exact plan remains the only success gate.
   #1465 connects the existing root-gated definite-failure rollback, authenticated predecessor and final status/plan into the train. [52981332550](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52981332550), 31 December 14:30:32 UTC, independently confirmed the exact committed generation with `REGISTERED_TRAIN_RELEASE_OK phase=already-committed writes=0`; all mutation and rollback jobs skipped. The live commit recovery is now proven by the third train; genuine live rollback remains unobserved (see P0 #3).
   [52993725651](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52993725651), 31 December 15:50:16 UTC, exercised the production train's exact dependency and predicate projection in the native GitHub scheduler. All four synthetic scenarios passed: recovered ambiguous apply, resumed commit after skipped apply, resumed rollback without replay, and hold on a foreign active lane. No secrets, host calls or mutation. This is native scheduler evidence; the independent 2 January train supplies the actual unattended mutable commit evidence.
2. **P0: second distinct normal release with the existing occupied bucket —
   PASS.** Independent exact plan and release-mode no-op confirmed zero writes; multiple-object inventory confirmed private custody below cap. Budget, signed lineage, host restore admission and
   authenticated publication/terminal status completed without new root
   review; ~36 minutes of wall time included orchestration and queue waits.
3. **P0: controlled rollback and concurrency rehearsal on staging — partial.** Real A1 isolated signed synthetic rollback and native common-operator rollback with an unchanged tunnel, exact predecessor and checkpoint are verified. The exact deployed-game rollback and two competing live backend intents are not yet proven. For the next live release, a definite genuine candidate failure is the only authorized automatic rollback trigger; do not manufacture a failure or switch a healthy game solely for test coverage. An independently admitted isolated rehearsal may strengthen evidence without changing the user runtime.
4. **P1: sustainable bounded backup lifecycle.** Define reviewed retention,
   capacity alarms and exact old-archive cleanup; preserve rollback history.
   No automatic deletion or broader credentials as part of this audit.
5. **P1: writable player save qualification.** Independently verify a
   synthetic authenticated write and recovery before enabling real player
   writes. This is separate from the successful read-only deployment.

## Next lane readiness: Tactics of Matthias (read-only, 31 December)

- [52985174257](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52985174257), 14:53:59 UTC: actual nonprivileged local HTTP source `c8b826d` ready, `source-current-shadow`, catalog contract identical to tracked shadow, writes=0. Observed image, mounted contract and authenticated gameplay remain unverified by this probe.
- The previous exact bound observer [52984603803](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52984603803) blocked with a generic probe error. The previously approved read-only V1 policy and current expected policy have different fingerprints; four observer closure modules changed while the semantic catalog contract stayed identical. This is a plausible cause, not a proven host error. No SSH, root reinstall or policy relaxation.
- [52378400738](https://github.com/evilsysadmin/tactics-of-matthias/actions/runs/52378400738) produced the genuine new signed native image at game main `4f8aa4b706f3c65dd417494d2df0c75a4ea4c955`, `sha256:1427d53e9732ab003a9ea058b8ee4dbd16f806271b1b6919fcfc5bdb6d9e3e5f`; origin proof header hardening and Go/native image CI passed. It is not deployed. The previously protected frontend and authenticated journey are independently recorded in [52366585793](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52366585793) and [52374013161](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52374013161). The new backend image is **not deployed**. The protected frontend source `2b47df97` is compatible with current game main `4f8aa4b7` (one commit, two modified origin-auth Go files, no frontend changes).
- [53002679696](https://github.com/evilsysadmin/shadowops-infra/actions/runs/53002679696), 31 December 16:50:12 UTC: actual protected synthetic SSO, desktop 1280 and mobile 390, exact published source/release and notes hash, existing checkpoint matched before/after, logout 204, `bootstrap_get=true writes=0`. The owner gates also passed before browser installation, before navigation and after verification. The canary intercepts the browser's create-if-absent campaign POST and returns only the real owner-scoped GET bootstrap; this is a read-only authenticated browser proof, not an ordinary campaign-creation or live backend release. Missing checkpoint is a hard stop, not creation. No frontend republish, SSH, new secret, game mutation or production change.
- No desired transaction exists for `registered-tactics`. Before any cutover: complete the P0 fleet evidence, verify exact installed predecessor/candidate provenance, per-lane scoped read-only backup credentials and private bounded custody, capacity and restore, phase-local authenticated proof and rollback. Extend the hosted lane orchestration without broadening the root boundary; keep one lane at a time. Do not infer new credentials, storage writes or release approval from this read-only audit.

Fleet cutovers remain on hold until P0 evidence is reviewed. The already-established Tactics read-only shadow is not a write authorization. Routine Tactical releases within the approved bounded staging envelope may continue; frontend-only changes do not create a backend backup or release. Then expand one game at a time, stop on drift, preserve rollback and keep production out of scope.
