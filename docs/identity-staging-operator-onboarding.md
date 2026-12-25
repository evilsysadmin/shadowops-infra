# Registered staging Identity: reduce A1 operator toil

### One-command registered Identity from the operator workstation

`make identity-registered-onboard PROJECT=shadowops-black-protocol` on a
clean checkout of reviewed Infra main uses the existing local Cloudflare
Access SSH route, existing Ubuntu operator sudo and existing authenticated
`gh` session. No new credentials, CI SSH, delegated sudo or runner on the
A1. The local operator explicitly invokes the command; it does not run
unattended in CI.

It pins main with a green exact-source Infrastructure contracts run, verifies the root-owned checkout, installs readers only if
the verified reader set differs, obtains the root receipt internally, and
dispatches the existing custody workflow once with a unique correlation ID.
It requires the exact successful workflow and custody receipt, rechecks
main, then invokes the existing locked config-only Atlas reconciliation.
The activation receipt must retain the exact previously observed image
SHA and digest. An already-active verified project is a no-op. No Vault
reference or credential is printed or transferred to the workstation.
The OCI read-only fingerprint may wait up to nine minutes for the single
command to be picked up; its execution limit remains 90 seconds. A real A1
observation on 23 December completed after the prior four-minute polling
limit had expired.
During Vault convergence, metadata may advertise the new version before
the CURRENT data plane serves it. The operator retries only reads of that
same lagging secret, never the CAS; a wrong identity, concurrent change or
mismatched bytes remains a hard stop. If the single write is acknowledged
but its bounded readback expires, the workstation can independently prove
the exact same root reader revision, existing custody and unchanged active
release before activating. Other workflow failures remain blocked.
SSH diagnostics are visible only in the local operator terminal; the host
payload emits a fixed stage label on rejection and no custody value.
Any other ambiguous dispatch/activation or main drift stops; inspect receipts
before starting another run. This reduces the four manual handoffs to one
local invocation; it does not grant GitHub general host authority.

Next phase (not enabled by this change): use the existing OCI Run Command
channel for a narrow staging-only registered operation adapter with a
root-pinned reader closure digest, independently validated custody and
activation receipts, and no caller-selected path or Vault. Keep root
code upgrades explicit and design a data-only catalog reconciliation
separately. Do not equate unrelated Infra changes with reader changes or
grant arbitrary privileged shell execution. Verify the adapter in
observation mode, then a new staging project pilot, before replacing the
existing operator route. No production or existing-game migration.


### Bounded registered consumer pilot (Tactics, post lifecycle v3)

The existing delegated image wrapper now also admits two exact verbs for
`tactics-of-matthias` only: `inspect-consumer` and `activate-consumer`, each
with the reviewed Infra main SHA, observed Identity source SHA and immutable
image digest. No caller-supplied path, Vault ID, image, generic root command,
account mutation or additional credential is accepted. The fixed private
Vault locator is used only by the installed root operator. The root wrapper
checks the current main and byte compatibility with the installed trusted
reader revision before and after each operation. Inspect returns only the
reader identity, live release identity and two custody/activation booleans.

Activation requires existing custody and re-checks the exact observed
source/digest inside the shared Atlas lock before any transition. The
post-lifecycle path requires the exposure fence, active scoped writer,
reviewed v3 backup timer and current isolated restore evidence, including
on an idempotent retry. It never uses the legacy restore path. The existing
registered transition retains the active signed image, preserves the other
consumer proofs and account lifecycle configuration, and keeps its verified
rollback. An unverified response stops; inspect before retry. The wrapper
then independently verifies the selected consumer and exact live image.

This change is an installed-policy prerequisite only. No workflow dispatch,
Vault CAS, root install, DNS/Pages publication or gameplay takes place on
merge. A later owner-controlled workflow must establish the exact root
reader proof, reconcile only the selected custody and verify the resulting
activation before any game/backend release.

The owner dispatcher admits the exact control-issue commands:

```
/shadowops staging identity-consumer-inspect tactics-of-matthias INFRA_SHA READER_SHA IDENTITY_SHA IDENTITY_DIGEST
/shadowops staging identity-consumer-reconcile tactics-of-matthias INFRA_SHA READER_SHA IDENTITY_SHA IDENTITY_DIGEST
```

`inspect` compares root-attested and Vault-observed custody without a CAS or
activation. `reconcile` proves the installed root readers, requires a fresh
schema-3 restore receipt before the CAS, reconciles the selected missing
proof once (etag protected), observes the exact readback and invokes the
bounded config-only activation. Main, owner-comment and active public release
are fenced before and after each call. Every OCI command submits once,
returns a closed metadata receipt, never uploads artifacts or retries an
ambiguous write. The workflow serializes with staging host operations and is
limited to the existing adopted Frankfurt instance and shared Vault. The
locked onboarding opt-in must be enabled. An active audience is not evidence
of authenticated gameplay; backend readiness and private publication are
independent gates.
