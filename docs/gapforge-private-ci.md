# ShadowOps Private CI — GapForge pilot

Initial scope: one repo-level runner for private `nullforgeops/gapforge`, in a disposable Ubuntu 24.04 x86_64 KVM guest on the mini-PC. **No production workflow cutover in this PR.** Native Actions runner with Docker inside the guest, not a container connected to the mini-PC Docker socket. No change to Cloudflare, OCI, identity, existing services or host networking.

## Shared capacity across ShadowOps and Nullforge

The mini-PC is the shared compute pool, not a shared GitHub runner registration. Both current owners are personal GitHub accounts; repo-level registrations cannot process jobs for arbitrary repositories in either account. Organization-level runner groups would require an organization and an explicit repository migration, which is not part of this proposal.

The long-term route for ShadowOps is a **separate private executor repository**, proposed as `evilsysadmin/shadowops-ci` (not created by this PR). Public source projects remain public. Do not attach this home runner directly to those repositories. A future executor must admit explicit source repositories and exact reviewed/protected-main SHAs, run only admitted test recipes, use ephemeral guests, reject arbitrary commands/ref inputs and keep deployment secrets out. Start with post-merge/manual verification; it is not automatically equivalent to a required PR check. Establish a secure evidence and check-publication protocol before replacing source-repository required checks.

One physical mini-PC, initially one guest/job at a time, separate registrations and freshly rebuilt guests for the two private destinations. The proposed ShadowOps executor will have label `shadowops-ci-canary`; GapForge retains `gapforge-ci-canary`. No shared runner filesystem, tokens or job credentials. Private executor creation, source admission, orchestration, external firewall and automatic provisioning are follow-up steps, not implemented here.

### Operator admission (trusted workstation, not the guest)

Use the GitHub CLI under the intended account. This helper is read-only and refuses public/fork/archived repos, wrong accounts, missing admin permission and unadmitted registration targets.

```sh
python3 host/private-ci-admission.py nullforgeops/gapforge
# Future, only after the private executor exists:
python3 host/private-ci-admission.py evilsysadmin/shadowops-ci
```

Copy only the reviewed bootstrap script into the guest. The workstation helper is a preflight, not a cryptographic authorization receipt; the guest cannot independently verify private visibility without credentials and requires explicit operator confirmation. Never copy workstation credentials into a job guest.

## Before bootstrapping

- On the mini-PC check hardware virtualization, available RAM/disk and existing workloads. Start with 4 vCPU, 8 GiB RAM and an 80 GiB bounded virtual disk if capacity permits. Use a fresh guest without host folders, USB/DAS/NFS, agent forwarding, shared clipboard or production credentials. Keep a clean pre-registration snapshot.
- Enforce isolation at the hypervisor/router, not just inside the guest (guest Docker membership is root-equivalent). Deny guest access to the host, management plane, home LAN, other guests, RFC1918/ULA/link-local and metadata endpoints, with explicit exceptions only for a dedicated DNS resolver and necessary infrastructure. Allow outbound HTTPS to GitHub Actions, GitHub package/release endpoints, Docker registries and approved package mirrors; allow package mirror HTTP only if needed. No inbound port forwarding. Verify both IPv4 and IPv6, including routes created by Docker. NAT alone is not isolation. Use local console for administration.
- Do not use a public repository or untrusted fork PRs. Restrict write/dispatch permissions and review workflows before execution. Never use `pull_request_target` to execute untrusted head code. Do not pass production secrets to this runner.
- Ubuntu 24.04 matches GapForge's Playwright hosted image. The full hosted image includes more tools than this pilot; Node/Terraform/Playwright installation and the seven-job migration remain a separate compatibility gate.

## Register the one-job canary

Review the PR first. Copy only the reviewed bootstrap script into the fresh VM (not a checkout with deploy keys). In the guest:

```sh
bash bootstrap-gapforge-runner.sh --check
sudo bash bootstrap-gapforge-runner.sh --isolated-vm nullforgeops/gapforge <VERSION> <SHA256>
# Future private executor canary:
# sudo bash bootstrap-gapforge-runner.sh --isolated-vm evilsysadmin/shadowops-ci <VERSION> <SHA256>
```

Obtain version and checksum from the Linux x64 runner instructions at https://github.com/nullforgeops/gapforge/settings/actions/runners/new or the corresponding official release https://github.com/actions/runner/releases. The script downloads the exact archive and verifies the checksum before extracting as an unprivileged user. No PAT, token file, or token in the command history; a temporary registration token is entered interactively and briefly passed to config.sh as required by GitHub. Do not share that token. No auto-start on reboot. An existing installation or non-VM environment is rejected; the VM detection is an accident guard, not a security proof.

The GapForge label is **gapforge-ci-canary**, with no default labels; the separate private executor label is **shadowops-ci-canary**. Only the reviewed one-job smoke should target it:

```yaml
runs-on: [gapforge-ci-canary]
permissions:
  contents: read
```

The canary should assert Linux x64, Docker daemon access, resource limits, and no host mounts; run a small disposable container and a secret-free test. Confirm the runner appears Idle first. The runner is ephemeral and deregisters after one job; verify its removal and destroy/revert the guest after the job. Do not reuse the registered snapshot or copied runner credentials.

## Next phase (not deployed)

Introduce a controlled, repository-scoped JIT runner factory with disposable VM per job or a reviewed limited pilot pool, short-lived registration, cleanup and external logs. No long-lived PAT in job guests. Test Node 22, Terraform 1.10.5, pinned Docker fixtures and Playwright Chromium with required dependencies. Keep all seven existing required checks and their names. Only after a successful isolated canary and full compatibility validation, switch jobs selectively via reviewed GapForge PR. A single VM may only run one job at a time; don't register a shared cross-account runner. Review Actions quotas, artifacts and billing separately. No assumptions that self-hosting resolves the current CI incident.

## Stop / rollback

Stop the service from the guest console with `sudo systemctl stop gapforge-ci-canary.service`. Remove the offline runner in the GapForge runner settings if the ephemeral job never completed. Destroy the guest and its disk/registered snapshots, or revert to the pre-registration snapshot. No host changes are made by this bootstrap. Do not disable GitHub required checks or alter billing.

## Verification boundary

Tests are offline shell/contract checks, not evidence that KVM, guest networking, Ubuntu packages, real registration or GitHub Actions work on the mini-PC. No provisioning or credentials have been used by CI. The operator must verify the external network boundary before registration.
