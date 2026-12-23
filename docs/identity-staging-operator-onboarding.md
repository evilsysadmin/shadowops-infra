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

