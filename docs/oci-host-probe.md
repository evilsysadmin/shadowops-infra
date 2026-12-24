# OCI existing A1 — nonprivileged host readiness check

Run `ShadowOps OCI · existing host probe` manually from protected `main`
**after** OCI Actions secrets have been installed in ShadowOps.

The script authenticates against OCI, ensures there is exactly one RUNNING
`VM.Standard.A1.Flex` named `chess-studio-staging` in compartment
`chess-studio-staging` with an operational Run Command agent, then issues
a **fixed, nonprivileged** host observation. This OCI API operation creates a
Run Command execution record; the on-host script performs reads only.

The probe checks: ARM64 host, existing Chess Studio checkout/deploy wrapper,
Docker/Compose availability, active Docker daemon and Chess Studio's loopback
staging API readiness on `127.0.0.1:4000`. It emits one success marker and
never prints remote stdout or allows user-supplied commands.

**Never run a deploy from this tool.** No `sudo`, Docker writes, Git fetch,
SSH, Terraform, Cloudflare, OCI IAM changes, secret materialization or service
restart. A green PR validates behavior against mocks; a manual workflow run
with real OCI credentials is required to demonstrate host readiness.

This is one incremental step toward the transfer of all Matthias
infrastructure operations to ShadowOps without a second competing owner.

## Production planning capacity observation

The optional `production-capacity` mode uses the **same pinned shared A1**,
same OCI identities, operator concurrency group and nonprivileged Run Command.
It reports only validated memory total/available, online CPU count, root
filesystem free and the free-space observation of the fixed conventional
Docker data path (or `unknown`). There is no Docker socket access, workload
restart, password/file-content read, tunnel, deployment or new token.

The owner may dispatch the fixed command through the existing staging owner
control issue (this is shared-host inventory, not a production deploy):

```
/shadowops staging a1-production-capacity <exact current Infra main SHA>
```

The child verifies the exact Infra SHA and request ID, checks main immediately
before and after the observation and emits a correlated
`SHADOWOPS_A1_CAPACITY_RECEIPT`. Do not use a partial observation without that
receipt. Existing host and Chronicles wrapper probes remain separate.

The conservative initial review floors are 2,432 MiB available RAM (1,408 MiB
current production Mongo/Identity/tunnel memory caps plus 1 GiB headroom) and
8 GiB free at the conventional Docker data path. These are **not** sizing,
disk-IO, workload isolation or production admission guarantees. A filesystem
reading does not prove Docker actually uses that path; if inaccessible, the
report says unverified, never infers it from root free space. Existing Chess,
Chronicles and staging service health, reserved-port ownership, independent
TLS/Mongo/tunnel/backup and a restore rehearsal remain separately necessary.
There are no automatic writes based on this observation.
