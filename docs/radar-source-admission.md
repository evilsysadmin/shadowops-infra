# Cyber Radar — source admission (read-only)

Source: evilsysadmin/shadowops-cyber-radar. Infra owns any future private Pages deployment; Radar owns the static source and green CI artifacts.

The independent verifier admits evidence only for the exact protected main SHA, successful Radar CI push and completed required steps, and a unique unexpired SHA-addressed artifact with GitHub SHA-256 digest. Inputs to admit() must come from authenticated GitHub API reads (including a fresh final branch read); the included fixed-origin API client acquires them using GH_TOKEN, without redirects. It does not enforce branch rules beyond GitHub's protected flag. Required review/check policy must still be verified separately before publishing.

Read-only live preflight (use an authorized read-only token in the environment):

```sh
python3 scripts/radar_source_admission.py check-current
python3 scripts/radar_source_admission.py check FULL_SHA
```

Rejects incomplete inventories, newer non-green CI runs and changes to main during admission. No fallback to stale successes. No artifact download is performed by this command.

Verify an already downloaded ZIP using its trusted GitHub digest:

```sh
python3 scripts/radar_source_admission.py verify-zip radar.zip FULL_SHA sha256:DIGEST
```

The independent exact file allowlist excludes editorial pages, drafts, source-provided Workers, and arbitrary extra paths. The ZIP digest, source SHA and manifest hashes must match. No extraction, DNS, Pages, Identity, or cloud changes are performed.

Outstanding: protection policy on Radar main; live verification of the metadata client against protected main; isolated ShadowOps ID audience/credential; audited edge gate for the canonical host and alias denial; private Pages/DNS provisioning and guest/authenticated smoke. Do not enable deployment before these are complete. The intended canonical staging hostname remains a proposal, not a provisioned address.

## Offline private release package (not deployed)

Proposed staging host: `staging.cyberradar.shadowops.dpdns.org`; proposed Identity audience: `cyberradar`. Both are default-off design choices, not registered resources. The dedicated proof binding is `SHADOWOPS_CYBERRADAR_SERVICE_CREDENTIAL`.

```sh
python3 scripts/radar_release_package.py prepare radar.zip FULL_SHA sha256:DIGEST out
python3 scripts/radar_release_package.py verify radar.zip FULL_SHA sha256:DIGEST out
```

Use only an independently admitted GitHub ZIP/digest; these commands verify bytes, not live admission. The original static assets are copied from the same verified in-memory archive, the source manifest is replaced by an Infra receipt, and the reviewed Radar worker is injected. Verification compares every byte to the original verified ZIP and current trusted worker, rejects extra files and symlinks. No upload or provisioning. Worker rejects noncanonical HTTPS hosts and aliases, requires signed Ed25519 audience-specific tokens plus live freshness before serving any allowlisted asset. Local-only files are denied even after login. Synthetic signed-token tests are not evidence of live Identity or Pages behavior. Audience registration, independent proof custody, protected main/checks and live guest/authenticated smoke remain required before deployment.

## Identity design registration (default-off)

The platform design contract now lists staging-only audience `cyberradar` and its exact origin, with status `explicit-opt-in-required-not-activated`. A contract test checks parity with the reviewed edge and rejects activation, cross-audience and production trust. This change is deliberately limited to the design registry. The running Go issuer, Vault bundle and Atlas deployment allowlists remain unchanged: a separate runtime/credential opt-in with live validation is required. No service rollout is triggered by this registration itself.

## Staging issuer runtime support (not enabled)

Go recognizes the exact Radar staging audience/origin and accepts an explicit consumer credential in staging service configuration. Legacy browser constructors do not enable Radar, and an absent enablement map denies it. Existing configured consumers are unchanged. No production issuer changes, Vault writes, service deployment or DNS changes. The operational bundle allowlists and explicit provisioning workflow still need separate updates before activation.

## Offline credential custody and Atlas candidate

`enable_cyberradar(bundle)` is an explicit, idempotent in-memory extension of the existing staging operator bundle, preserving all other values. `identity_staging_atlas_cyberradar_config.candidate_config(active, vault_service)` accepts only a single new independent Radar proof and retains the exact active Atlas database settings, other consumers and signing/TLS material. These functions do not read/write Vault, print secrets, provision users, or activate services. A separately authorized operator and exact pinned release/rollback checks are required before actual custody and rollout. Tests use synthetic credentials only.

## Dedicated Vault-only operator (not executed)

With authorized OCI staging custody in the environment, `python3 scripts/radar_identity_vault.py check` reports only presence and current version. Explicit `enable OBSERVED_VERSION` requires the exact observed version, a unique existing ACTIVE named secret, stable metadata and a matching CURRENT bundle. It creates no secret from scratch; uses OCI `if_match` with the observed ETag and no write retries, then checks exact readback. On uncertainty, perform a fresh check; do not blindly retry. This is a Vault-only operation; it never invokes tunnel/DNS setup or activates Identity. Live OCI permissions and readback have not been tested. No credentials in stdout, argv, PRs or CI artifacts. Do not use generic provisioning concurrently; it does not yet share this CAS contract.

## Radar-specific Atlas transition contract (offline)

`radar_atlas_release_pair.py` recognizes only the fixed new Radar mount and the existing admitted predecessor mounts. It reuses the existing Compose and container checks without expanding legacy operators' allowlists. The same durable pending journal binds both exact image/config pairs, and unverified rollback leaves it intact. This callback contract does not install a root operator, authorize an image, read private configuration or call Docker. A future operator must acquire the shared Atlas lock, independently admit a pinned image, verify backup/restore, preflight both configurations and check all public audiences. No deployment authority is granted by this change.

## Activation preflight orchestration (offline)

`radar_atlas_activation.activate_radar` sequences trusted host callbacks for restore evidence, independent admission of both images, normalized Compose policy, existing public release and exact callbacks, creation-only private candidate custody, both connectivity preflights, and final rechecks before the shared journal transition. It verifies all old consumers after rollback and all expected consumers after candidate activation. Callback return values are trusted only within a future reviewed privileged host adapter under the shared lock; this module has no CLI, host/network access or deployment authority. Tests exercise synthetic callbacks and actual temporary journals, not live Atlas.

## Fixed host observation adapter

`radar_atlas_host_observation.HostObservation` implements the read-only Docker container, public release SHA and callback checks for the future locked host operator. Public requests use fixed HTTPS endpoints, no proxy/redirect and require HTTP 200. The callback must be the exact `body[data-return-url]` attribute, not a substring. This is not an authenticated session smoke. An existing pending transition now blocks even candidate staging/preflight. The adapter is not installed, delegated or executed on the host; runner tests are synthetic.

## Radar connectivity adapter (not installed)

The dedicated adapter requires a fixed immutable release, separately admitted image, trusted root-owned directories and a singly linked 0400 service-owned configuration. It reuses the isolated Docker preflight with temporary network cleanup, without expanding the legacy CLI or its config allowlist. A privileged caller must hold the shared lock and supply the independently verified image admission and fixed runner. Tests use synthetic metadata and commands only; no connectivity or provider operations were executed against staging.

## Private Atlas configuration adapter

`radar_atlas_private_config.PrivateConfig` accepts only fixed staging service paths, validates trusted directories and exact private metadata, rechecks inode metadata after reading, and creates only the Radar candidate through the existing creation-only helper. Existing candidates must match exactly; no rotation, overwrite, provider access or service activation. Future integration must hold the shared Atlas lock. Synthetic tests only; not installed or exercised on the host.

## Integrated host operator (not installed)

`radar_atlas_host_operator.update` connects the existing observation, private custody, backup/restore, connectivity and rollback adapters under the shared Atlas lock. The fixed Compose runner only normalizes configuration or recreates Identity alone, with no build/pull or dependency restart. Before each cutover/rollback it revalidates the exact Compose policy and shared-host guard. The expected previous release must match the live container. No CLI, sudoers, workflow or deployment authority is added. Trusted image-provenance verification and live Vault custody acquisition must still be wired by a protected caller; tests use synthetic adapters. No real host operation has been performed.

## Signed Identity image admission

`radar_identity_image_admission.verify_image` is now the default admission callback for the integrated host operator. It uses the existing GitHub `identity-service.yml` signed build-provenance chain, exact repository, main ref, source SHA, OCI digest, predicate and image subject. A failed/missing verifier blocks; no unsigned fallback. The standalone read-only check is `python3 scripts/radar_identity_image_admission.py FULL_SHA sha256:DIGEST`. Requires trusted `gh` and authorized read access; no new credential is provisioned by this change. A protected caller must still provide actual staging Vault custody and authorize execution. Tests use synthetic verifier responses; no live cryptographic verification or host installation has occurred.

## Existing Vault reader integration

`radar_atlas_host_operator.update_from_vault` reuses the installed Identity instance-principal bundle reader and validates the bundle through the existing service derivation. Radar must already be provisioned. The authorized caller resolves the adopted staging Vault; this integration performs no writes to Vault and emits no secret. The host operator rereads the derived service custody immediately before the pending transition; changed or unreadable custody blocks activation. This is a value recheck, not an atomic lock spanning OCI and Docker. No privileged installation or live execution is included. Existing CI tests use synthetic bundle material.

## Explicit root-only installation and entry point

The existing SHA-pinned Identity SSH installer now installs the Radar modules and a root-only (0700) executable `/usr/local/sbin/shadowops-identity-atlas-cyberradar`. No sudoers delegation or automatic invocation is added. Root must independently authorize the release pair, resolve the adopted staging Vault, and have working GitHub/registry read access. The command accepts `deploy VAULT_OCID atlas|snooker|staradvs OLD_SHA OLD_DIGEST NEW_SHA NEW_DIGEST`. It loads only fixed installed helpers and calls the integrated guarded operator. The existing installer also maintains existing Identity components and its backup timer; run it only via the established approved host installation process, not merely to test syntax. No installation or activation has been attempted. The actual signed image, Vault custody, host permissions and smoke remain to be verified in staging.
