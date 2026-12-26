> **CKA pasa a local.** Su repositorio e historial se conservan en `evilsysadmin/cka-exam-simulator`. Los workflows antiguos de publicación de CKA están bloqueados; usa [la retirada operativa](docs/cka-retirement.md) para eliminar sus servicios, Pages, DNS, túneles y secretos dedicados. Identity y los demás proyectos permanecen activos.

# ShadowOps Infra

**Canonical infrastructure control plane for ShadowOps products**: Chess Studio, Chronicles, CKA Simulator and future games/services.

Application repositories own **source, tests and immutable build artifacts**.
ShadowOps Infra owns **OCI/Cloudflare infrastructure, deployments, runtime
configuration, promotion/rollback and shared SRE automation** once each
resource's ownership has been explicitly transferred and verified.

**Adoption is incremental, never implied by this README.** A PR or green CI
does not prove ownership transfer or a running production service.

## P0 — ShadowOps Identity before new CKA authentication

See [platform roadmap](docs/ROADMAP.md), [Identity isolation / migration ADR](docs/identity-platform.md)
and [tracking issue #287](https://github.com/evilsysadmin/shadowops-infra/issues/287).

Target: separate **Identity Staging** and **Identity Production**, each serving
all products of its own environment; no cross-env user DB, signing keys,
cookies, secrets, issuer trust or permissions. Track rollout and acceptance per
environment and consumer in the linked ADR.
Use Strangler Fig + Branch by Abstraction + Expand–Contract to migrate the
existing Chess Studio IdP and Chronicles SSO, with rollback and no big-bang cutover.

The authenticated **CKA staging lab POC is published** on the existing A1.
See the [live verification receipt](docs/evidence/cka-lab-staging-2026-11-01.md)
for exact source, public checks and the remaining real-user acceptance gate.
This staging receipt does not establish a completed production Identity migration.

Infrastructure handoff procedures remain in
[platform ownership](docs/platform-ownership.md). Release/deploy automation
must continue to pass exact-SHA gates, including validated staging and
production separation.

Branch rules and required checks across the ShadowOps repositories are declared in
[GitHub governance](docs/github-governance.md) (audit-only until enabled per repository).

## CKA staging operator commands

From this repository on your operator workstation, with `make`, Bash, Git,
OpenSSH and a working `cloudflared` installation:

```bash
make help
make cka-lab-bootstrap
make cka-lab-inspect
```

After the runtime inspection succeeds, prepare the private Kubernetes cluster:

```bash
make cka-lab-cluster-bootstrap
make cka-lab-cluster-verify
```

The first command fetches the exact current protected Infra main on the A1,
verifies the installed runtime, then runs the pinned tool installation,
cluster bootstrap and live verification as `shadowops-cka-lab`. It does not
rerun the rootless-runtime installer. Allow several minutes for pinned image
downloads and initialization on the bounded A1. The bootstrap refuses existing
cluster state rather than adopting or deleting it; use the inspection target
for an existing cluster. Verification uses the existing root-owned source without fetching, changing
the checkout, installing tools or creating state.

Success includes `CKA_LAB_CLUSTER_VERIFIED` with `kubernetes_ready=true` and
ends with `CKA_LAB_OPERATOR_CLUSTER_BOOTSTRAP_COMPLETED labs_enabled=false`. This is the
private cluster only. API credentials, the lab tunnel, browser publication and
authenticated live acceptance remain subsequent steps.

After the private cluster verifies, start the authenticated controller privately:

```bash
make cka-lab-api-start
make cka-lab-api-verify
```

The start target resolves protected Infra main and uses the immutable release in
`deploy/cka-lab-staging-release.json`, whose exact source, four source workflows,
two architectures and signed provenance are admitted by CI when the pin changes.
The A1 command rechecks current CKA main/CI and the pulled ARM64 image revision.
A superseded pin fails closed and must be reviewed/admitted again; it never
falls back to an older image or mutable tag. Normal unrelated Infra checks keep
using the dynamic published-image proof.

The operator root process reads only the existing CKA account configuration,
fetches current public Identity keys over verified HTTPS and passes the narrow
authenticated-staging configuration over a private stdin pipe to the lab user.
No credential is passed in shell arguments, environment, logs or artifacts.
That user writes 0600 files and 0700 state under its existing private home.
The existing account service and Identity signing keys are not modified.

Only `cka-lab` starts, with the existing Compose limits and no host port or
tunnel. Initial start refuses any existing controller project; inspect it
instead of blindly repeating start. Verification checks the actual container
mounts, networks, cgroups, release, readiness and rejection of anonymous lab
requests. It never installs, pulls or restarts anything.
`CKA_LAB_PRIVATE_API_VERIFIED` still reports `public_endpoint_enabled=false` and
`candidate_acceptance_verified=false`: real authenticated candidate acceptance,
dedicated tunnel/DNS and the lab-enabled browser release remain later gates.

Once the real private API verifies, publish the authenticated staging POC:

1. In GitHub Actions, run **CKA labs · publish authenticated staging POC** from
   protected `main`. It admits the controller, checks existing Pages ownership,
   prepares only the lab tunnel/DNS and encrypted token, then waits for HTTPS.
2. When the workflow reaches **Wait for the operator to run make
   cka-lab-tunnel-start**, run on your operator workstation:

   ```bash
   make cka-lab-tunnel-start
   make cka-lab-tunnel-verify
   ```

3. The workflow verifies the exact public API and anonymous denial, builds the
   dedicated lab frontend without cloud credentials, then publishes to the
   existing `cka-account-staging` Pages project and verifies both releases.

The token is stored only in the existing default OCI Vault under a lab-only
secret name. The OCI agent stages a 0600 **nonsecret locator**, never the token
or a root command. The operator reads the encrypted secret with the already
installed SDK/instance principal, passes it over private stdin, and only the
lab user writes its private env file and starts the bounded connector. No new
OCI agent sudo permission, VM, disk, Vault or master key is introduced.

Capacity checks enumerate subscribed regions/compartments and all existing
tunnels before mutation, fail on missing permission or ambiguous custody, and
log only aggregate counts. The guards conservatively stay within
[150 Always Free Vault secrets](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm)
and [1,000 no-cost tunnels](https://developers.cloudflare.com/tunnel/features/tunnels-for-platforms/).
An identical retry does not rotate the secret or create another tunnel. Foreign
DNS/ingress/custody is never overwritten. A failed partial preparation keeps its
owned resources for diagnosis and an idempotent retry.

Start is an initial activation, not an upgrade: if a connector already exists,
use the verification target and rerun the publication workflow as needed.
Publication evidence explicitly leaves `candidate_acceptance_verified=false`:
the final real-user check is logging into staging, preparing an exercise,
repairing it, grading and finishing it from the browser.

If `cloudflared` is an asdf shim without a selected version, select one you
already have installed. For example, where version 2026.10.7 is available:
`ASDF_CLOUDFLARED_VERSION=2026.10.7 make cka-lab-bootstrap`.

`cka-lab-bootstrap` uses the existing Cloudflare SSH tunnel to
`ubuntu@ssh-chess-studio-staging.shadowops.dpdns.org`. Sign in to Cloudflare
Access as usual and use your already-authorized Ubuntu SSH identity with
noninteractive sudo. For an existing non-default key, use
`CKA_OPERATOR_SSH_KEY=/path/to/key make cka-lab-bootstrap`; the key stays on your
workstation. Normal SSH host-key verification remains enabled.

The helper resolves current protected Infra `main`, verifies the root-owned,
clean `/opt/shadowops-infra` checkout, rechecks the exact SHA on the A1 and runs
the existing installer preflight, installation and runtime inspection. It stops
on local checkout changes or a moving source; it never resets or cleans your
files. The first install creates the bounded dedicated rootless user/runtime,
using 8 GiB of the existing boot disk and no new OCI VM or volume.

Success ends with `CKA_LAB_OPERATOR_BOOTSTRAP_COMPLETED labs_enabled=false`.
This prepares the runtime; Kubernetes, real Identity configuration, the lab
tunnel and browser activation remain subsequent deployment steps.
`cka-lab-inspect` only invokes the fixed installed inspector: it performs no
Git checkout, installation, service start or repair. It fails if the runtime
has not been installed. See the [full CKA lab runbook](docs/cka-lab-staging.md).

If SSH disconnects during bootstrap, installation status is unknown: inspect
before attempting another install. When the SSH tunnel is unavailable, run
the GitHub Actions workflow **CKA labs · shared A1 Compose preflight** from
`main` with `action=inspect-runtime`. This invokes only the installed read-only
wrapper through the OCI agent and may queue behind other A1 host operations.
The installer prints `CKA_LAB_INSTALL_STAGE` progress markers. Its APT calls
suspend `needrestart` for that process only, simulate the dependency plan and
reject upgrades, removals or pending configuration of existing host packages.
