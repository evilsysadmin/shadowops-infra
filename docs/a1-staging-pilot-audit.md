# Registered staging release: first live pilot audit

**30 December 2026 — Tactical staging: PASS. Fleet expansion: HOLD.**
This is evidence of one live API-only registered deployment, not of a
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

## Stability and scale assessment

- **Publication and recovery — real PASS.** Native ARM64 fixture tests also
  cover controlled API-only switch and isolated rollback. A successful
  fixture is not a live rollback of Tactical; that remains unproven.
- **Idempotency — partial actual evidence.** Ambiguous apply was not replayed,
  exactly one registered archive is present and the journal reached a
  terminal state. A repeat actual plan on new Infra main `1e49849` returned
  already-committed with zero writes. A second distinct release still needs
  live proof.
- **Concurrency — partial.** Protected front-end deliveries and unrelated
  CI can proceed without the backend operator writing them. Native tests
  cover crash/lock/recovery and two queued generations. Two live backend
  mutation intents competing for the adopted A1 remain unproven. Keep the
  narrow existing host guard, not a global Git or manual release lock.
- **Toil — improved, not solved.** The final root repair was installed only
  once after its independent review; plan, challenge, browser evidence,
  budget, apply, status, challenge, browser evidence and settle were
  delegated through GitHub without SSH or any subsequent review. They
  required individual requests by the controller. After prerequisites
  passed, the actual release took about 31 minutes to commit, chiefly
  orchestration/agent waiting and recovery, not a measured game downtime.
- **Capacity and ongoing custody — partial.** The fixed storage envelope
  is 24 MiB per encrypted archive, 256 MiB dedicated, eight-day minimum
  retention and exact occupied inventory (PR #1453). Retention is not an
  expiration policy. Future releases must stop safely at the cap; do not
  add automatic deletion until its independent policy is reviewed.

## Prioritized blockers before enrolling another game

1. **P0: one resumable automatic train.** Submit one exact admitted lane,
   transaction, Infra SHA and already published frontend. The controller
   uses the existing fixed plan / auth / budget / apply / status / settle
   verbs and protected signer identities. Read-only status reconciles
   ambiguous outcomes; never reissue apply after an unknown result. A
   terminal transaction is a no-op. No provider credentials in the
   coordinator, no generic shell, no root approval for routine releases.
   Root-code/perimeter changes still require separately authorized review.
2. **P0: second distinct normal release with the existing occupied bucket.**
   Verify that budget, exact lineage, snapshot/restore, authenticated
   publication and terminal readback complete without root review.
   Measure wall time and actual queue waits, not just CI duration.
3. **P0: controlled rollback and concurrency rehearsal on staging.** Use a
   separately admitted candidate and a dedicated synthetic checkpoint.
   Exercise the actual rollback path and verify the exact previous image,
   session and checkpoint rather than merely health HTTP 200. Do not
   intentionally roll back a healthy player runtime without authorization.
4. **P1: sustainable bounded backup lifecycle.** Define reviewed retention,
   capacity alarms and exact old-archive cleanup; preserve rollback history.
   No automatic deletion or broader credentials as part of this audit.
5. **P1: writable player save qualification.** Independently verify a
   synthetic authenticated write and recovery before enabling real player
   writes. This is separate from the successful read-only deployment.

Fleet expansion remains on hold until P0 evidence is reviewed. Then expand
one game at a time; stop on drift, preserve rollback and keep production
out of scope.
