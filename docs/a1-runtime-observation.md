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
