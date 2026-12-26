# ShadowOps project onboarding

The declarative staging catalog lives in `config/projects/`. Identity's
existing platform contract remains authoritative for registered audiences and
origins. The project descriptor links that contract to source access, delivery
and optional application services. It contains references to secret names only,
never secret values.

## First slice: deterministic offline plan

```sh
python3 scripts/project_onboarding.py tactical-shadowops
```

This validates the entire project catalog, rejects duplicate resource ownership
and emits ordered phases. It does not read cloud inventory, deploy, grant
authority or confirm live readiness. A plan with `not-checked` phases is not
evidence of a functioning environment.

Tactical is the pilot for issue #837. Its current protected source token and
provisioned Vault credential will be reused in later reconciliation. Backend
and Mongo persistence are explicitly deferred so the first playable staging
release does not depend on them.

## Next slices

Wire common read-only inventory adapters, shared Identity activation with
signed image and rollback checks, and existing protected delivery adapters.
Use one approved operation, resume safely after failure, preserve existing
consumers and reject ambiguous ownership. Do not copy another game-specific
privileged operator. Keep production out of scope. Migrate earlier projects
only after parity is demonstrated.

## Central release discovery contract

The shared `release_inventory(project, reader=...)` adapter observes the registered
repository's exact current main and matching successful push runs. It is read-only,
rechecks main after discovery, and never treats an arbitrary green workflow as
artifact admission or deployment proof. The caller must supply a repository-scoped
reader; existing Tactical admission remains authoritative. Next: explicit standard
CI/artifact contract, common scoped credential provider and a bounded central
reconciler. Prefer eliminating per-game long-lived dispatch PATs rather than copying
the Tactical wakeup workflow. Issue #837 owns the migration. Keep existing delivery
paths until a second project proves parity.

### Shared admission core

Tactical and Bridge Squad use `project_release_admission` for exact-main CI and
artifact metadata evidence, with their existing workflow/job/artifact names,
size ceilings and package verifiers preserved. Bridge Squad retains strict
repository and artifact-run binding; Tactical retains its existing metadata
compatibility until real evidence supports stricter binding. New profiles use
strict defaults. This is not a shared publisher or a credential migration.

### Standard protected-web-v1 release profile

The optional descriptor `release` field now supports `{"profile": "protected-web-v1", "max_zip": 31457280}`. The profile fixes the source workflow (`ci.yml`), job (`validate`), six required steps (simulation, build, distribution validation, browser smoke, source revision and artifact upload), and derives the artifact prefix from the registered Pages project. Descriptors cannot disable repository or artifact-run provenance checks or remove required jobs/steps. The exact-main metadata admission function is read-only and does not attest ZIP bytes or live delivery. Tactical is the first descriptor; its existing publisher is unchanged until strict live parity is verified. No credentials or new permissions are introduced.

### Form POST navigation (protected-web-v1 Worker)

The shared Worker template (`edge/protected-web-identity-gate.template.mjs`)
accepts `POST` on page paths, not only `GET`/`HEAD`, so static games can
navigate with forms and keep URLs free of query strings. It follows
Post/Redirect/Get:

- Admitted only same-origin (`Origin` = exact host), with a live session,
  `application/x-www-form-urlencoded`, no query string, body ≤ 2 KiB,
  ≤ 24 unique fields, keys `^[a-z][a-z0-9_]{0,31}$`, values ≤ 128 characters
  without control characters. Rejections keep their status (400/403/413/415).
- Success answers `303 See Other` to the same path and sets
  `__Host-shadowops_form` (base64url of the urlencoded form; `Path=/; Secure;
  SameSite=Strict; Max-Age=30`, readable by the page). The page reads it once,
  clears it and keeps the values in `history.state` for reloads.
- A signed-out post gets a plain `303` to the same path, so the login page is
  reached by `GET` and the browser never offers to resubmit.
- `/api/*` and `/_shadowops/*` keep their own contracts; the form never reaches
  static assets. Fields are navigation state chosen by the user, never secrets.

### Read-only live metadata admission

With an already-authorized repository-scoped read token in `GH_TOKEN` (required
for private sources), run:

```sh
python3 scripts/project_onboarding.py tactical-shadowops --admit-current-release
python3 scripts/project_onboarding.py tactical-shadowops --admit-release EXACT_40_HEX_SHA
```

These commands use the registered profile, not the legacy publisher's policy.
They require the exact current main, green required workflow steps, and strict
run/repository/artefact provenance. The reader permits only the necessary
repository-scoped GET routes, rejects redirects and bounds response sizes.
A successful result is explicitly metadata-only; archive bytes and deployment
remain unverified. No dispatch, upload, publish or credential retrieval occurs.
A failed check exits nonzero. Keep the existing publisher until real parity
has been demonstrated.

### Tactical live parity observation

During an actual Tactical staging publication, the existing legacy admission
remains authoritative. Immediately after it, a temporary read-only shadow step
runs strict descriptor admission for the same source SHA and compares the
source SHA, run ID, artifact ID and digest. Only an exact match emits
`STRICT_RELEASE_PARITY_OBSERVED`. Failures remain visible in the step log but
do not authorize or block the existing legacy publisher. The strict result is
not wired to any deployment inputs. Remove the shadow step and switch the
authoritative metadata admission only after reviewing real parity evidence;
preserve the existing archive verification, package and deployment gates.

### Central metadata profile registry

The shared admission module owns both `protected-web-v1` and
`sealed-html-v1`. Bridge Squad uses the latter with its existing two required
jobs, exact private-release artifact prefix and 2,000,000-byte ZIP ceiling.
The archive/package checks and delivery paths remain unchanged. The staging
onboarding catalog still accepts only `protected-web-v1`: Bridge Squad's
current production release is not a staging activation, and no new staging
descriptor or Identity grant is implied by this profile extraction.

Bridge Squad now uses the same bounded GitHub evidence reader as descriptor
admission, with its existing mandatory read token and repository/workflow
allowlist. Its compatibility entry point and ZIP/package checks remain intact.
Artifact downloads stay outside this metadata transport.

The shadow comparison also runs on a successful no-op reconciliation, using
fresh read-only legacy and strict evidence for the same SHA. This removes
the dependency on a new deployment for parity observation. Manual historical
verify mode stays unchanged. The shadow step cannot write deployment outputs
and remains non-authoritative; a failed observation must not be interpreted
as a successful parity result.

### Godot Web from private R2: private-r2-godot-v1

`{"profile": "private-r2-godot-v1", "max_zip": <= 52428800}` is the shared
release profile for Godot Web games. Their WASM exceeds the Pages per-file
limit, so the build is meant to ship from a private R2 bucket behind
Identity, never as Pages files. It generalizes the Pawn Action path, which
keeps its own scripts until it proves parity.

Admission is the same strict exact-main metadata check, with the profile
fixing the source contract: workflow `web-export.yml`, job `export`, steps
`Import and export a non-published candidate`, `Boot the export in Chromium`
and `Upload SHA-bound Web candidate for Infra admission`, and artifact
`<pages-project>-<sha>`. Only a `push` run on main counts: the game exports,
boots and uploads a candidate on every push to main, and the shared staging
signal asks for its delivery (`docs/private-r2-staging-update.md`).

The profile is eligible for the shared locked-domain phases (empty Pages
project, deny-all holding Worker, staging domain). Pages publication, the
protected-web Identity Worker and the registered package adapter still
require `protected-web-v1`, so `publish-frontend` stays
`blocked-specialized-delivery` until the private delivery adapter is reviewed.
Black Protocol uses it (`max_zip` 32 MiB; its first explicit export,
run 51303077437, was a 13.0 MB ZIP with a 39.5 MB `index.wasm`).

For the locked-domain phases the operator still only observes the exact
current main (`main-observed-not-admitted`) for this profile: those phases
publish nothing, and the game's main moves faster than explicit exports.
Admission of an exported build belongs to the private release step. The
fleet release observer (`fleet_release_catalog`) leaves the profile out, as
it compares canonical Pages deployments that these games never have.

### Private R2 bucket for private-r2-godot-v1

Each project on the profile gets one dedicated bucket,
`<pages-project>-private` (Black Protocol: `blackprotocol-staging-private`),
derived from the descriptor by `scripts/project_private_r2.py`. Pawn Action
keeps its own bucket scripts and is refused here.

- `plan` is offline and prints the bucket and the credential name.
- `inventory` is GET-only: the exact bucket, `r2.dev` disabled and no custom
  domains (even a disabled one is refused). Absent counts only on
  Cloudflare's NoSuchBucket (10006).
- `create` needs the exact bucket name as confirmation, sends at most one
  POST, and rechecks privacy. A timeout is an unknown outcome: re-inventory,
  never retry blindly. It never uploads objects, edits domains or deletes.

The manual workflow runs only from the exact current Infra main, in the
`staging` environment, with the project's
`SHADOWOPS_<PROJECT>_PAGES_PROVISION_TOKEN`. That token needs
**Account → Workers R2 Storage → Edit** in addition to its Pages and DNS
permissions; Cloudflare cannot narrow it to one bucket, so the code pins
the exact bucket instead.

```sh
gh workflow run project-private-r2-bucket.yml --ref main -f project=shadowops-black-protocol -f operation=inventory
gh workflow run project-private-r2-bucket.yml --ref main -f project=shadowops-black-protocol -f operation=create -f confirm_bucket=blackprotocol-staging-private
```

### Offline private R2 candidate

`scripts/project_private_r2_package.py` turns an admitted export ZIP into
`runtime/` plus a deterministic `release.json`, without network access.
The ZIP must match the admitted digest and may contain only the closed list
of single-thread Godot Web files (HTML, JS, WASM and PCK required; icons and
audio worklets optional; no folders, links or other names). The content ID
is the first 16 hex characters of SHA-256 over each file's name, hash and
size, like Pawn Action's. Keys are `releases/<id>/<file>` in the project's
own bucket. `validate` recomputes everything from disk, and
`publishAuthorized` is always false: uploading is a separate step.

Black Protocol run 51303077437 (main e2d94d57) gives release
`38ddb728f2dade2f`: 7 files, `index.wasm` (39.5 MB) too large for Pages.

```sh
python3 scripts/project_private_r2_package.py prepare shadowops-black-protocol --zip web.zip --source-sha SHA --run-id RUN --artifact-id ID --digest sha256:DIGEST --out candidate
python3 scripts/project_private_r2_package.py validate shadowops-black-protocol --out candidate --source-sha SHA
```

### Immutable upload to the private bucket

`project-private-r2-release.yml` (manual, exact Infra main, `staging`)
admits an explicit export, downloads it, prepares the candidate and then:

- `plan`: checks bucket privacy and inventory, reports the release ID and
  `confirm` value, and writes nothing.
- `upload` with `confirm_release=releases/<id>`: create-only PUTs
  (`If-None-Match: *`) of `releases/<id>/<file>`, SHA-256 readback of every
  object, and a final privacy check. Existing objects must match byte for
  byte and are never overwritten. The bucket may hold only release objects,
  within 1 GiB. An uncertain PUT stops for a re-inventory, never a retry.

Admission here (`allow_ancestor=True`) accepts an exported SHA that main
has moved past, proved with the compare API (strictly ahead, never behind
or diverged). Everything else still requires the exact current main. S3
keys are derived from the project's provisioning token (token ID and
SHA-256 of its value), so no other credential is used. Nothing is served:
no pointer, Worker or Identity change happens in this step.

```sh
gh workflow run project-private-r2-release.yml --ref main -f project=shadowops-black-protocol -f source_sha=SHA -f operation=plan
gh workflow run project-private-r2-release.yml --ref main -f project=shadowops-black-protocol -f source_sha=SHA -f operation=upload -f confirm_release=releases/ID
```

### Private R2 Worker (compiled, not deployed)

`scripts/project_private_r2_worker.py` compiles the staging Worker for a
private-r2-godot-v1 project from a validated candidate. It is the shared
`edge/protected-web-identity-gate.template.mjs` (same login, session
exchange, cookie and live freshness check per request). Only the delivery
step differs: instead of `env.ASSETS` it streams from the `PRIVATE_R2`
binding.

- The release ID, file names, content types and exact byte sizes are
  compiled into the Worker. No binding, variable, query or header selects
  another object. A missing or resized object is a 503, never a 404.
- Signed-out visitors get only the login page and the bucket is never read.
  `Range` is refused, every request re-verifies the session.
- Godot responses carry `no-store`, COOP/COEP/CORP and a CSP that allows
  only same-origin scripts, `wasm-unsafe-eval` and the staging issuer.
- `package` writes only `_worker.js` and `_routes.json`; no Godot byte.

`plan` and `upload` compile it for every admitted release, so a release
cannot reach the bucket without a Worker that can serve it. Deploying it
needs the project's Identity consumer and its service credential binding
(`SHADOWOPS_<AUDIENCE>_SERVICE_CREDENTIAL`), which this step does not
create.

```sh
python3 scripts/project_private_r2_worker.py shadowops-black-protocol package --candidate DIR --out EDGE_DIR
```

### Registered Identity for private-r2-godot-v1

`ConsumerPolicy` (scripts/project_registered_identity.py) admits
`private-r2-godot-v1` descriptors as registered staging consumers, like
`protected-web-v1`. Such a project may register an audience shorter than
its project name (Black Protocol: project `shadowops-black-protocol`,
audience `blackprotocol`). The audience must still be the hostname label
(`staging.<audience>.shadowops.dpdns.org`), unique in the catalog and
pending in `config/identity/platform-contract.json`. The policy resolves
either the project or the audience; a key that names one project and
another project's audience is refused. `protected-web-v1` keeps
audience equal to the project.

Registration grants no authority: custody, Atlas activation and Pages
publication are separate, explicitly authorized steps, and the Pages
web publisher still requires `protected-web-v1`.

### First private-R2 staging publication

After the existing registered custody and activation sequence below has
completed, a first-publication operator can dispatch
`project-private-r2-first-publish.yml` on main. This is separate from the
regular web publisher and currently has exactly one reviewed credential
mapping (Black Protocol). It needs the exact successful holding request
and holding SHA, the admitted source SHA whose export was already uploaded,
and the exact `releases/<id>` path. Confirm
`PUBLISH_PRIVATE_R2_STAGING_FIRST`. The existing
`SHADOWOPS_REGISTERED_PAGES_APPLY=enabled` gate remains required.

The operator verifies the private bucket and each object's bytes against
the admitted artifact, verifies the active Identity callback and existing
consumer proof, and checks the exact deny-only shell and domain ownership.
It makes one binding PATCH (only the consumer secret and private R2 binding
in the staging project's main deployment configuration), verifies both
bindings without allowing preview bindings, rechecks canonical SHA/UUID,
then uploads the Worker-only package exactly once. It observes the exact
composite deployment tag and anonymous denial on the canonical hostname
and old/new Pages aliases, including every runtime filename. No R2 object
is uploaded, overwritten, or deleted in this step.

A successful receipt does **not** prove authenticated gameplay. An operator
must complete a sign-in and launch in a real browser before advertising the
game as playable. On any failure after binding or upload, inspect the
provider state before a new operation; do not rerun this first-publication
workflow against an already bound project. Production is not affected.

### Registered custody and activation (non-portal projects)

The same sequence as the portal, generalised to any project admitted by
`ConsumerPolicy` except `universe-portal` (which keeps its own commands and
`portal-registered-custody.yml`). Main must not move between steps 1 and 3:
the root receipt names the exact reviewed Infra SHA, and the workflow refuses
any other.

1. Operator SSH on the A1, root, from a clean protected checkout:

   ```sh
   cd /opt/shadowops-infra
   sudo git fetch origin main
   sha="$(sudo git rev-parse origin/main)"
   sudo git checkout --detach "$sha"
   sudo bash host/install-identity-staging.sh "$sha"
   ```

2. Read-only proof that the installed readers accept this project's proof
   (a synthetic, in-memory proof if custody is still absent):

   ```sh
   sudo /usr/local/sbin/shadowops-identity-atlas-project verify-registered-readers shadowops-black-protocol "$VAULT_OCID"
   ```

   It prints `REGISTERED_READERS_LOCAL_VERIFIED project=… reader_sha=…
   files=… source_sha=… digest=… custody=absent active=false`.

3. `project-registered-custody.yml` with that `project`, `reader_sha`,
   `reader_files`, `identity_sha` (the receipt's `source_sha`) and
   `confirm=CREATE_REGISTERED_STAGING_PROOF`. It rechecks current main,
   the live Identity release and a fresh installed-reader fingerprint, then
   makes one compare-and-swap that adds only this project's proof. It never
   rotates another proof and never activates.

4. Root on the A1, config-only activation behind a fresh reader proof:

   ```sh
   sudo /usr/local/sbin/shadowops-identity-atlas-project reconcile-registered shadowops-black-protocol "$VAULT_OCID"
   ```

   It reuses the locked registered Atlas transition (same image, new
   registered config, rollback to the exact previous release) and prints
   `REGISTERED_RECONCILE_OK project=… status=activated`.

The reader catalog pin (`identity_staging_registered_reader_policy.CATALOG`)
must list every descriptor in `config/projects/`; a test enforces it, since a
drift breaks every custody probe.

### Source-only release registrations

`config/release-sources/` adds metadata-only registrations for projects whose
current release contract is independent of staging activation. Bridge Squad
uses `sealed-html-v1` there. The repository is derived from the validated
project filename/identity; the profile owns workflow, jobs and provenance.
Source-only entries require an explicitly supplied read token and cannot
shadow a staging descriptor or reuse another registered artifact prefix.
They do not register Identity, Pages, DNS, backend, or deployment authority.

```sh
python3 scripts/project_onboarding.py matthias-bridge-squad --admit-current-release
```

The existing Bridge Squad publisher remains unchanged; source-only admission
is not evidence that the ZIP or any deployed environment is verified.

### Tactical authoritative cutover

Real shadow parity was observed in Infra run 48645434832 for source
`b9c3e7f86630c87434c6c8e4b81b3dcc5000d303`, run 48642409733 and artifact
16452934443, with matching SHA-256 digest. The protected Tactical publisher
now obtains its admission outputs from the strict descriptor policy only.
There is no permissive fallback; a rejected proof stops publication before
Identity or Pages mutations. The temporary shadow comparison is removed.
No-op and historical verify modes retain their existing behavior. ZIP,
package, source rechecks, Identity and deployed release checks are unchanged.
The legacy module remains available for compatibility and archive verification
pending a separate cleanup.

### Bridge Squad authoritative catalog

Bridge Squad's existing metadata admission entry points now resolve the
source-only catalog registration instead of constructing a separate policy.
The compatibility adapter pins repository, artifact namespace, workflow,
mandatory token and strict provenance, and refuses a catalog ZIP budget
above the independent archive safety ceiling. Missing or invalid catalog
evidence fails closed; no fallback is available. The sealed HTML archive
and manifest checks, read-only sealing, and explicit staging/production
approval gates are unchanged. CI also watches the catalog dependencies.

### Read-only multiproject reconciliation

`scripts/project_release_reconcile.py` observes strict metadata admission for
all registered sources (maximum 25 per invocation), or a repeated
`--project` selection. Supply each existing authorized read token through
its own environment variable: Tactical uses `TACTICAL_SOURCE_READ_TOKEN`,
Bridge Squad uses `MATTHIAS_BRIDGE_SQUAD_SOURCE_READ_TOKEN`. There is no
cross-repository `GH_TOKEN` fallback and no automatic secret retrieval.

```sh
python3 scripts/project_release_reconcile.py
python3 scripts/project_release_reconcile.py --project tactical-shadowops \
  --reference tactical-shadowops=EXACT_40_HEX_SHA
```

A reference is caller-supplied, not an observed deployment. The result
distinguishes admitted metadata, matching/differing references and blocked
source evidence; a blocked project does not prevent reporting the others.
Every row explicitly denies publication authority and leaves archive and
deployment unverified. Any blocked row exits nonzero. No scheduled workflow,
dispatch, deployment, new token or cloud access is introduced in this slice.

### Canonical staging metadata observation

Add `--observe-staging` to the batch CLI to inspect registered staging
Pages projects using the existing GET-only inventory client and a dedicated
`CLOUDFLARE_INVENTORY_READ_TOKEN` plus `CLOUDFLARE_ACCOUNT_ID`. The usual
Cloudflare publishing token is deliberately not a fallback. No new credential
is provisioned by this change. Only exact ownership and a successful, clean,
ad-hoc main canonical production deployment of the staging Pages project
yield a canonical SHA; latest previews are ignored. Source-only projects
remain not registered for staging. The output distinguishes canonical SHA
alignment from verified deployment, archive integrity or Identity access.
No observation grants publication authority.

### Advisory reconciliation plan

```sh
python3 scripts/project_release_reconcile.py --observe-staging --plan
```

The optional plan is derived from the same observation report and does not
perform additional provider calls. It distinguishes missing source evidence,
source-only registrations, absent or invalid staging resources, canonical
SHA matches and differences. A match recommends verification, not a claim
of health; a difference recommends candidate review, not a deployment.
Caller-supplied reference SHAs cannot substitute for canonical observations.
All actions are advisory and explicitly deny publication authority; archive,
Identity and deployment verification are still separate gates.

### Public protection observation

With the existing dedicated inventory read credential, run
`python3 scripts/project_release_reconcile.py --observe-staging --observe-protection --plan`.
This optional check uses the same canonical Pages snapshot, verifies fail-closed
production and preview metadata, probes only exact project/deployment aliases
and the registered staging host, and checks the registered Identity login
entry marker. Public requests send no token and follow no redirects. A failed
observation recommends investigation even if the source and canonical SHA
match. Guest denial and login entry are observations, not authenticated
access, full Identity verification, archive integrity or deployment authority.
No cloud writes, additional credentials or automatic publication are introduced.

### Manual fleet observation workflow

From trusted Infra main, use Actions > ShadowOps · fleet release observation
(read-only), or `gh workflow run project-release-observation.yml --ref main`.
The observer runs offline contracts first, then reads all registered sources
and registered staging metadata/protection, with an advisory plan. It uses
the existing Tactical source read credential, the read-only workflow token
for the public Bridge Squad source (as in its existing workflow), and the
dedicated Cloudflare inventory read token. Secrets must be available to this
workflow at repository or organization scope; it intentionally does not enter
a deployment environment. Missing access reports blocked, never falls back
to publishing credentials. No credential is created or copied here.

The run summary shows source, staging, protection and proposed action per
project. The JSON report is retained for three days even on partial failure;
the run remains failed when observation reports blocked. No schedule,
deployment permissions, automatic dispatch, promotion or cloud mutation.

The fleet observer also runs on a trusted main push changing its own workflow
file only, so reviewed workflow changes can be validated live without manual
dispatch. This is not a periodic schedule, source-triggered deployment or
general push trigger. The read-only permissions and scoped credential boundary
are unchanged. The actual summary block is tested with a mixed blocked/admitted
report.

### First live fleet observation and missing credentials

Run 48654126492 (Infra 843a2272) admitted Bridge Squad source
2100835989b5860686ac1821f3de91fdd2046e38 and retained the report on partial
failure. Tactical source and Cloudflare inventory were blocked; both
TACTICAL_SOURCE_READ_TOKEN and CLOUDFLARE_INVENTORY_READ_TOKEN arrived empty
in this workflow. The account ID and Bridge workflow token were present.
This does not establish whether the Tactical credential exists at another
scope. Do not copy a deployment environment secret to repository scope
without reviewing the access boundary. Provision only a dedicated inventory
read credential (Pages read, zone/DNS read for the managed resources);
never reuse a publishing token. Missing credentials now have fixed
diagnostics and cause no provider calls. No credential value is reported.

### Operator runbook: activate the read-only fleet observer

This is the remaining owner-side setup for issue #837, not another deployment
workflow. Run the following from the L14 with the correct authenticated
GitHub CLI account. The observer never needs a publishing token.

1. In [GitHub App settings](https://github.com/settings/apps), create or reuse a
   private dedicated read-only App. Use the existing ShadowOps homepage,
   disable webhooks and user OAuth authorization if unused, request only
   repository Contents and Actions read (Metadata read is implicit), and
   install on selected repositories, initially only tactical-shadowops.
   Generate a private key locally; use the **Client ID**, not a client secret.
2. In [Cloudflare API tokens](https://dash.cloudflare.com/profile/api-tokens),
   create a dedicated token with Account Cloudflare Pages read for the
   managed account and Zone read/DNS read for the managed zone only.
   Do not grant Edit or use the existing publication credential.
3. Set the repository configuration. The following commands intentionally
   prompt for values or read the PEM directly rather than placing secrets in
   command-line arguments. Do not enable shell tracing. Keep the PEM outside
   the repository with restrictive permissions and follow local key custody.

```bash
REPO=evilsysadmin/shadowops-infra
gh auth status --hostname github.com
# Client ID is not a secret.
gh variable set SHADOWOPS_SOURCE_READ_APP_CLIENT_ID --repo "$REPO"
# Replace with your actual local PEM path; never commit the file.
gh secret set SHADOWOPS_SOURCE_READ_APP_PRIVATE_KEY --repo "$REPO" < "$HOME/path/to/source-read-app.private-key.pem"
# Enter the new read-only token at the interactive prompt.
gh secret set CLOUDFLARE_INVENTORY_READ_TOKEN --repo "$REPO"
```

Check the repository-level configuration with one local command:

```bash
make fleet-observer-doctor
```

This first verifies the active GitHub account is evilsysadmin, then lists
only repository secret names and inspects the two App variables without
printing their values. Exit 0 means metadata ready, 1 means missing or
disabled configuration, and 2 means wrong account or inspection unavailable.
This checks presence only, not validity, permissions, organization/environment
secrets or installation scope. API access failures are not interpreted as
missing secrets. It never writes configuration or dispatches workflows.

Only after confirming the App installation and the inventory token's scopes:

```bash
REPO=evilsysadmin/shadowops-infra
gh variable set SHADOWOPS_SOURCE_READ_AUTH --body github-app --repo "$REPO"
gh workflow run project-source-read-matrix.yml --ref main --repo "$REPO"
gh run list --workflow project-source-read-matrix.yml --branch main --limit 5 --repo "$REPO"
# Substitute the newly triggered run ID, not an earlier attempt:
gh run view RUN_ID --repo "$REPO"
gh run download RUN_ID --repo "$REPO" --pattern 'matrix-fleet-report-*' --dir ./fleet-observation
```

Acceptance: discover, observe, consolidate and fleet jobs actually run;
Tactical and Bridge source metadata are observed/admitted; Tactical canonical
Pages and public protection evidence are available. Review drift and pending
source CI separately from credential failures. A green run with skipped jobs
does not count. An admitted matrix SHA is not a fresh publish authorization,
and authenticated access and deployed bytes remain unverified.

If activation fails, retain the diagnostics, disable App mode explicitly with
`gh variable set SHADOWOPS_SOURCE_READ_AUTH --body legacy --repo evilsysadmin/shadowops-infra`,
and leave the protected publishers untouched. Legacy mode may still lack
observer credentials; it is not a bypass. Revoke a suspected compromised App
key or token in its owning provider rather than copying privileged secrets.
Only retire duplicate observer paths after live parity.

References: [GitHub App registration](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app),
[GitHub CLI secret set](https://cli.github.com/manual/gh_secret_set),
[Cloudflare token permissions](https://developers.cloudflare.com/fundamentals/api/reference/permissions/).

### Opt-in GitHub App source-read pilot (implementation notes)

Use a dedicated **read-only** GitHub App rather than expanding personal PATs.
Install it only on approved source repositories; repository permissions are
Contents: read, Actions: read (plus GitHub's mandatory Metadata: read).
No administration, write, deployment, workflow dispatch or secret permissions.
For the initial Tactical pilot, set the repository variable
`SHADOWOPS_SOURCE_READ_APP_CLIENT_ID` and secret
`SHADOWOPS_SOURCE_READ_APP_PRIVATE_KEY`, then explicitly set
`SHADOWOPS_SOURCE_READ_AUTH=github-app`. The pinned official token action
requests only tactical-shadowops and the two read permissions, and revokes
the temporary token at job completion. The App private key never reaches the
observer environment. Keep the App itself read-only, not merely its tokens.
No App is created or installed by this PR.

Unset or `legacy` selects the existing scoped Tactical read credential.
App mode never falls back to a PAT; unknown modes give an empty credential.
If token issuance fails, the workflow remains failed but the observer can
still report other projects after successful offline contracts. Bridge Squad
retains its existing public-source workflow token. This is a one-private-repo
pilot, not yet a dynamic credential matrix or a publisher migration.
Cloudflare inventory still needs its separate dedicated read-only credential.

### Catalog-driven GitHub App matrix pilot

The separate source-read matrix workflow discovers private staging release
registrations from the validated catalog (maximum 25). It does not infer
privacy from source-only token requirements; those entries remain excluded.
Discovery needs no credentials and runs on trusted main changes to its
own workflow or manual dispatch. The App jobs run only with explicit
`SHADOWOPS_SOURCE_READ_AUTH=github-app`, use one repository-scoped read
installation token per matrix job, and retain only strict metadata proofs.
No token is placed in matrix output or artifacts. One failure does not
cancel other jobs. There is no PAT fallback, Cloudflare access or deployment.
The existing fleet observer remains unchanged until live App parity is proven.
Registering another private staging source with a release profile makes it
discoverable; actual access still requires explicit installation of the
read-only App on that repository.

### Same-run private source evidence consolidation

The App matrix adds an unprivileged aggregation job that downloads only
source proof artifacts from the same workflow run and attempt. It rebuilds
the expected project list from the checked-out catalog, validates each
metadata receipt and its exact artifact name, digest and source run IDs,
and reports absent/invalid evidence as blocked. No tokens or provider
credentials enter this job. The consolidated JSON includes Infra revision,
run and attempt, and is retained even on partial failure. It is an
observation, not a signed deployment authorization or a substitute for
fresh admission at publish time. Previous run attempts are not reused.
The existing fleet observer is unchanged.

### Advisory matrix report input

The reconciler supports `--matrix-report PATH` for a local consolidated
report from the same Infra run, attempt and revision, validated against
the complete private source catalog. This is a local metadata contract,
not cryptographic authentication of a report. Matrix projects never fall
back to private source tokens; missing or invalid rows block. Other
sources retain normal live read behavior. The matrix SHA can be compared
with canonical staging, but is marked not rechecked and the advisory
plan requests fresh source evidence before release review. No publisher
consumes the report and no action is authorized. The existing workflows
are unchanged until the input contract has passed CI.

### Same-run advisory fleet workflow

In opt-in GitHub App mode the source-read matrix now finishes with a fleet
reconciliation job. It accepts the consolidated report only from the same
workflow run and attempt, and validates the report against the checked-out
Infra revision. A failed matrix can still produce a partial report; if
the report is absent or invalid, the fleet job fails closed. No private
source tokens or App private key reach this job. Bridge Squad uses its
existing read-only workflow token; Cloudflare uses the dedicated inventory
read credential only. The fleet report remains advisory and is retained
for three days. This workflow does not replace the legacy fleet observer
or change any publisher. The pilot remains opt-in pending live parity.

### Tactical legacy transport cleanup

The compatibility CLI now uses the same bounded GET-only metadata transport
as Bridge Squad, with exact routes and redirect denial. Required protected-web
steps and digest/SHA patterns are shared. Its legacy metadata policy and
output shape are retained for existing callers; the authoritative Tactical
publisher still uses strict catalog admission and immutable promotion.
Neither archive validation nor deployment credentials are changed.

### Shared artifact byte integrity

Tactical and Bridge Squad now use one bounded digest-verification helper,
rejecting empty, linked, oversized or digest-mismatched input. Both inspect
the verified byte snapshot rather than reopening the path inside their ZIP
validators. Game-specific entry allowlists, expanded budgets and manifest
checks remain in their respective adapters. Tactical also explicitly rejects
encrypted entries. Packaging and publisher orchestration are unchanged;
this is not a claim that subsequent package preparation shares the snapshot.

### Package preparation from verified snapshots

The game-specific validators expose their validated byte snapshots to the
packagers without changing existing verify-archive CLI receipts. Tactical
reads its source receipt and copies Vite entries from the verified in-memory
ZIP; Bridge Squad uses the exact verified HTML directly. Replacing the input
path after validation cannot change the packaged source bytes. This does not
replace later output-manifest verification or the protected publish fences.

### Shared Pages project reconciliation

The Tactical and Bridge Squad provisioners now delegate their identical
ownership inspection, create-if-absent, policy comparison, drift repair and
post-read verification to one engine. The adapters keep their project identity,
existing client write allowlists, error class, CLI and output receipts. Both
already-converged projects remain no-ops; no new publication or DNS operations
are introduced. This is shared reconciliation logic, not a generic write API
or a new privileged onboarding workflow.

### Shared Pages write transport

The existing Tactical and Bridge Squad write adapters share the same bounded
HTTP request/response transport and sanitized numeric provider diagnostics.
Each adapter still checks its own existing method, path and payload rules
before calling the transport; this refactor does not broaden them. The
Tactical adapter also supports the existing Identity-binding operation.
No automatic retries, new credentials or additional workflow are introduced.

### Shared Pages inventory transport

Bridge Squad production and Tactical staging now use the same read-only
Cloudflare GET client and bounded response/error handling. Bridge Squad retains
its explicit production ownership inspection; the generic staging catalog
and staging-only inspection entry point are not broadened. No credential,
mutation or publication change is introduced.

### Shared Pages ownership inspection

Staging inventory and the fixed Bridge Squad production adapter now share the
same zone, project, branch, alias, custom domain and proxied CNAME checks.
The generic inspect and canonical observation entry points still reject every
production identity before reading the provider. The sole legacy production
entry point has a fixed Bridge Squad project and hostname and returns only
inventory, never authenticated-delivery evidence. Existing error diagnostics,
read paths and receipts are preserved. No new write capability is introduced.

### Shared release manifest contract

Tactical and Bridge Squad use common manifest serialization, pinned identity
verification, file receipts and bounded duplicate-free JSON reading. Valid
manifest formats remain unchanged, including the Bridge production-only
source_repository field. Both reject noncanonical schema/authentication and
file-size types; Tactical now also requires the exact known top-level keys.
The 2 MiB manifest ceiling is independent of the existing artifact budgets.
Game-specific Worker and runtime/HTML verification stay in their adapters.

### Shared canonical deployment metadata

Fleet staging observation, Tactical alignment and Bridge Squad alias bootstrap
now use one strict parser for successful clean main direct-upload canonical
metadata. Existing owner checks, expected SHA checks, guest/Identity audits,
error categories, deployment ID fences and publication authorization remain
in the respective callers. Preview/latest deployments never stand in for the
canonical deployment. Parsing metadata alone is not delivery verification.

### Tactical immutable prior deployment identity

The existing promotion adapter now pins the canonical Pages deployment UUID
alongside its source SHA. Both existing pre-write fences require that pair to
remain unchanged while revalidating candidate lineage and artifact evidence.
The canonical observer compares the owned staging snapshot against the private
policy snapshot. Missing IDs and same-SHA redeployments fail closed. Initial
activation and exact-head paths are unchanged. The UUID check is a bounded
observation, not an atomic provider compare-and-swap.

### Shared immutable canonical identity fence

Tactical and Bridge Squad now use the same validated SHA/UUID pair comparison.
The common contract rejects invalid or changed identities without provider
writes. Existing adapters retain their scope, guest/Identity requirements,
lineage checks, error categories, and publication permissions. This is a
bounded precondition check, not an atomic Cloudflare compare-and-swap.

### Shared promotion pin persistence

The promotion engine exposes a write-once local pin contract for a selected
candidate, binding the source repository and workflow, canonical deployment
UUID, full source SHA, strict evidence receipt and package digest. Reads are
bounded to 16 KiB, reject duplicate JSON keys, links and mismatched package
inputs. A pin is not a signature, archive proof or publication authorization;
callers must still revalidate live lineage, canonical identity, package bytes
and trusted Infra revision. The Tactical promotion adapter uses this contract for selection and both
existing pre-write fences. A new run creates its own pin; repeated creation
in the same runner fails closed. No workflow or credential changes.


### Common DNS-first onboarding: Pawn Action pilot

Pawn Action is registered in the same project catalog with its existing
canonical hostname, Pages project and Identity audience. Its source is public.
It deliberately has no generic protected-web release profile: Godot WASM/PCK
requires the existing private R2 delivery adapter, not the small HTML package
publisher. Generic publish/Pages apply and generic Identity activation remain
ineligible until a reviewed delivery profile is integrated. No app-local
backend or database is requested by this descriptor.

From the operator workstation (no credentials):

    python3 scripts/project_onboarding.py pawn-action --check-public

For Cloudflare ownership and an independent external reachability observation:

    gh workflow run project-onboarding.yml --ref main --repo evilsysadmin/shadowops-infra -f project=pawn-action -f mode=inspect

The shared inspect mode uses only the existing dedicated inventory read token
for the provider step. Public DNS/HTTPS is checked separately without credentials.
A 503 locked shell can prove connectivity, not authentication or playable
release. Compare the workstation result with the runner's result when ISP
blocking is suspected. No DNS write, identity activation or publication is
performed by inspect. Continue with the existing Pawn Action staging runbook
for exact-main Godot admission, private R2 delivery and authenticated gameplay.


### Single operator entrypoint (staging only)

```sh
make onboard-game PROJECT=pawn-action
make onboard-game PROJECT=pawn-action MODE=public
make onboard-game PROJECT=pawn-action MODE=status
make onboard-game PROJECT=pawn-action MODE=verify
make onboard-game PROJECT=pawn-action MODE=inspect
```

Default plan and scaffold are offline. Public checks DNS/HTTPS from this
workstation; inspect dispatches the existing read-only protected-main workflow.
Remote requests require the authenticated evilsysadmin GitHub CLI account and
are disabled in CI. A submitted dispatch does not mean the job succeeded.
For Tactical, `make onboard-game PROJECT=tactical-shadowops MODE=apply` invokes
the existing protected reconciler and waits for its exact correlated run and
guest-denial and deployed-SHA checks. It records a pending request before
dispatch; rerunning the command observes an uncertain request without sending
it again. Success reports what that run verified, not authenticated gameplay.
The staging environment approval and existing source/Identity gates still apply.
`make onboard-game PROJECT=tactical-shadowops MODE=verify` runs the existing
read-only audit and waits for its correlated result; it never publishes.
Status observes local DNS/HTTPS and any existing local onboarding journal
without creating files or starting workflows. It is a point-in-time observation;
it does not verify the current source, Identity, deployment or gameplay.
For other eligible registered `protected-web-v1` projects, apply admits the
source, reconciles an absent or empty dedicated Pages project, deploys a
deny-all holding Worker, and attaches its staging domain when the independent
project credentials exist. It checks locked HTTPS from the workstation and
reports the remaining Identity and game-publication adapters as blocked.
Interrupted Pages, holding and domain requests are observed by their saved
request IDs and are not automatically submitted again. These phases require
the existing staging workflow enable flag and credentials.
For Tactical and eligible registered games, use
`make onboard-game PROJECT=<slug> MODE=resume REQUEST_ID=<printed-id>`
to observe only the matching local pending request without dispatching
another workflow. A successful registered phase records its ready state;
a subsequent explicit MODE=apply may continue to the next phase. Failed
or uncertain evidence preserves the journal. This is not a live deployment
audit or an authenticated gameplay check.
For other eligible registered projects, MODE=verify admits current source
metadata and checks the deny-only HTTPS holding surface without dispatching
a workflow or creating/updating the local journal. It remains blocked for
playable staging until Identity and game publication can be verified; neither
historical journal evidence nor a locked HTTP response proves provider ownership.
For Pawn Action, verify discovers source main, dispatches one correlated
read-only audit, derives the immutable release from the admitted CI artifact,
and checks bucket privacy, the canonical protected Worker and workstation HTTPS.
It does not check authenticated asset access or prove playable gameplay.

For Pawn Action only, the already-reviewed locked-domain adapter from #972
is also available through this same facade. After reviewing the inventory,
explicitly request its canonical DNS reconciliation:

```sh
make onboard-game PROJECT=pawn-action MODE=dns CONFIRM=staging.pawnaction.shadowops.dpdns.org
make onboard-game PROJECT=pawn-action MODE=dns-audit
```

The DNS action delegates to pawn-action-domain-reconcile.yml on main and
retains its first-holding-deployment and deny-only alias checks, protected
staging environment, confirmation and HTTPS audit. It never deploys gameplay
or changes Identity/R2. Eligible registered projects instead use the shared
MODE=apply domain phase described above. Review workflow outcomes before
retrying an unknown result.

For a new project, use MODE=scaffold (optionally SOURCE_ACCESS=public), then
review and register the proposed descriptor and Identity audience before
calling plan/inspect. Generic publication is not granted by registration.

For a game without a reviewed delivery profile, generate a safe locked-domain
proposal in one command (no files, provider calls, or permission grants):

```sh
make onboard-game PROJECT=example-game MODE=scaffold SOURCE_ACCESS=public PROFILE=locked-holding-v1 HOST_SLUG=example
```

The proposal includes the exact descriptor, inert Identity registration,
unclassified persistence registry entry (no storage provisioning),
unique host and Pages namespace, onboarding credential profile and
the operator commands. Review and merge those declarative changes first.
Then `MODE=credentials` checks the required token metadata using the
authenticated ShadowOps GitHub CLI account. It reports names and presence
only; no token values or scope claims. For new locked-domain projects, use
one common `SHADOWOPS_STAGING_ONBOARDING_TOKEN` in the protected Infra
`staging` environment only, with Pages Write for the ShadowOps Cloudflare
account and DNS Write for the ShadowOps zone (and only necessary read
permissions). Keep the existing separate inventory-read secret. Pages
and DNS grants are account/zone-wide, not hostname-scoped: never expose the
writer to application repos, PR jobs, Identity activation or release
publication. The reviewed registered target, exact-main fence, empty-project
checks, fixed deny-only Worker bytes and domain ownership checks remain
mandatory. There is no fallback to another token. Existing release profiles
keep their previous credential selection; the current Black Protocol
legacy credentials are explicitly named. Any future legacy binding requires
review; there is no dynamic secret lookup. No forced migration or revocation.

Once the common token exists, `MODE=apply` orchestrates all three locked
phases from one command; the durable journal resumes without replaying
unknown writes. `MODE=verify` reports the locked HTTPS surface, not gameplay.
The published CI and Identity gates remain independent.



### Locked staging domain without a release profile: Black Protocol

`"staging_domain": "locked-holding-v1"` is an explicit descriptor opt-in for
a project that has no reviewed release profile yet. Black Protocol started
here and now uses `private-r2-godot-v1`, which keeps the same domain phases. It may only reuse the
shared phases empty Pages project, deny-all holding Worker (404 with
`x-shadowops-holding-shell: deny-only-v1`) and staging domain. It cannot be combined with `release`, and publication keeps requiring
`protected-web-v1`: `project_registered_pages_provision._target` and first
publish still refuse it. Source is observed as the exact current main SHA
only (`main-observed-not-admitted`); no CI or artifact admission is claimed.

Black Protocol (Godot web, repository `evilsysadmin/ShadowOps-black-protocol`,
registered with the lowercase slug `shadowops-black-protocol`) is the first
such project: Pages `blackprotocol-staging`, hostname
`staging.blackprotocol.shadowops.dpdns.org` and the inert staging Identity
audience `blackprotocol`. Like Pawn Action, its WASM/PCK will need a private
R2 delivery profile before any game is published; until then the game stays
unpublished in `scripts/game_identity_exposure.py`.

```sh
make onboard-game PROJECT=shadowops-black-protocol
make onboard-game PROJECT=shadowops-black-protocol MODE=apply
make onboard-game PROJECT=shadowops-black-protocol MODE=verify
```

Apply stops as blocked until the project-scoped
`SHADOWOPS_SHADOWOPS_BLACK_PROTOCOL_PAGES_DEPLOY_TOKEN` and
`SHADOWOPS_SHADOWOPS_BLACK_PROTOCOL_PAGES_PROVISION_TOKEN` exist in the
staging environment. A 404 `deny-only-v1` holding response proves the locked
domain, not Identity, a release or gameplay. The first complete apply
succeeded on 2026-12-23 (Pages 51280701216, holding 51280865360, domain
51281066908); this is historical runner evidence, not current state.


### Tactics of Matthias: independent locked staging domain

Register `tactics-of-matthias` with the locked holding profile, dedicated
Pages project `tactics-staging`, hostname
`staging.tactics.shadowops.dpdns.org` and inert staging-only audience
`tactics`. This is independent of Tactical ShadowOps and Chronicles.
The Go API and its dedicated Mongo database are deferred. The independently
reviewed private-R2 Vite release profile is now declared alongside the
locked-domain contract, so Identity custody can be planned without changing
DNS. Neither registration authorizes runtime, login activation or gameplay
publication.

```sh
make onboard-game PROJECT=tactics-of-matthias MODE=plan
make onboard-game PROJECT=tactics-of-matthias MODE=apply
make onboard-game PROJECT=tactics-of-matthias MODE=verify
```

The same locked-domain contract requires a dedicated empty Pages project,
verified deny-all shell, and the shared staging onboarding writer
before attaching DNS. `MODE=credentials` checks its staging metadata once;
no per-game onboarding token is required. Verify the canonical HTTPS 404 holding marker and
provider receipt; no game launch link until independent authenticated
gameplay is verified. Production remains unchanged. For the explicit locked-only profile,
a completed apply returns `locked-domain-ready` (exit 0) only after
the historical domain receipt and fresh HTTPS denial observation.
Read-only verify returns `locked-domain-observed` (exit 0) on fresh
deny-only HTTPS; it does not prove live provider ownership. Both
report `game_ready: false`, `publication_authorized: false` and
the remaining Identity, game-publication and authenticated-gameplay steps.
Missing evidence still returns blocked (exit 1). Existing release profiles
are unchanged and cannot equate a holding page with gameplay readiness.

### Consolidated locked onboarding: opt-in pilot (disabled by default)

The Tactics pilot completed Pages, holding and DNS in 6m29s using one
writer, but each phase repeated the offline contract job and required the
operator to stay connected. The consolidated mode dispatches one protected
main workflow with one contract job, then exact sequential Pages, holding
and domain jobs, preserving the existing global write fence. No additional
GitHub write credential is needed.

This new mode is disabled unless `SHADOWOPS_LOCKED_ONBOARDING_ENABLED=enabled`
and the existing registered Pages apply opt-in are set. Only an explicitly
registered locked-only project, owner dispatch from main, first run attempt
and explicit `RECONCILE_REGISTERED_STAGING_PAGES` confirmation are allowed.
The workflow derives its source SHA and correlation from the selected main
revision and immutable GitHub run ID; manual request/holding IDs must be
empty. Before any mutation the reader must observe an entirely absent
project and domain, and creation revalidates that absence under the normal
ownership/digest fences. Existing or partial projects fail closed.

The read-only `verify_same_run` evidence contract requires the exact
first-attempt in-progress locked workflow run, registered project/run title,
owner/main/Infra SHA, successful contract (including request admission),
Pages and holding jobs (including fresh preflight and exact required steps),
and the still-running domain job. Foreign run names, attempts, incomplete
job inventories and skipped checks block. The domain phase independently
revalidates the canonical deny-only shell and domain ownership before any
write. Existing separate completed-holding-run proof remains unchanged.

Recovery remains a distinct gate. `project_locked_recovery.observe`
distinguishes absent project, empty fail-closed project, exact previously
verified holding, partial domain and fully owned deny-only HTTPS. It
corroborates prior holding proof or successful earlier jobs of a completed
combined workflow, even when a later phase failed; matching canonical
deployment SHA/ID and live perimeter are rechecked. Candidate phases are
advisory: every report has `write_authorized: false`. An interrupted run
must not be rerun or replaced by another fresh dispatch until its provider
state and receipts are reviewed; unknown and partial writes stay blocked.
No automatic resume or repeat uploads are granted by this pilot.

Once reviewed and explicitly enabled for a genuinely new registered locked
project, dispatch `project-onboarding.yml` from main, select
`locked-onboard`, enter the project slug and the confirmation; leave the
other input fields empty. The three jobs use one shared staging writer and
the existing separate read-only inventory credential. Do not rerun this
mode against Tactics, whose domain is already ready. No Identity activation,
game publication or production writes. Legacy flows remain available and
unchanged; live pilot is still required.

### Pawn Action: from DNS to protected gameplay

The existing locked-domain audit succeeded in run 49175788663 on 2026-12-13
(HTTPS holding shell returned 503 and its status returned 200). This is
historical runner-side evidence, not proof of workstation accessibility or
current state. Vault provision succeeded in run 49261352971, but the live
Identity callback check failed in 49269030483 on 2026-12-14. Do not retry DNS
writes simply because this separate authentication check failed. The existing
root-local shared operator documented in docs/pawn-action-staging.md is the
reviewed path for activating the already-provisioned consumer on A1 (#989).

The common facade can now request the existing live Identity check and
private release workflow without new deployment authority:

```sh
make onboard-game PROJECT=pawn-action MODE=identity-check
# After source visual acceptance, merge and green current main push CI:
make onboard-game PROJECT=pawn-action MODE=release-prepare SOURCE_SHA="$SOURCE_SHA"
# Only after reviewing successful prepare and live Identity evidence:
make onboard-game PROJECT=pawn-action MODE=release-activate SOURCE_SHA="$SOURCE_SHA" CONFIRM="$CONFIRM_RELEASE"
make onboard-game PROJECT=pawn-action MODE=release-audit SOURCE_SHA="$SOURCE_SHA" CONFIRM="$CONFIRM_RELEASE"
````

Set SOURCE_SHA to the reviewed exact 40-hex source main SHA and CONFIRM_RELEASE
to the exact pawn-action/releases/<16hex> confirmation from the prepare
receipt. The protected workflow independently revalidates current main,
artifact bytes, confirmation, Identity, private R2 and Pages bindings. No
Draft PR merge, host activation, token provisioning or publication is implied
by these facade commands. A dispatch receipt is not a successful run or an
authenticated game journey; inspect the run and test the browser afterwards.
Other registered games remain ineligible for these Pawn Action-specific modes.


### Restore evidence reconciliation during consumer activation

On 2026-12-14 the real Pawn Action activation stopped at restore admission:
the existing encrypted Atlas backup verified successfully, but the matching
quarantine restore receipt did not. A fresh rehearsal of that exact backup
allowed the existing guarded operator to complete the config-only deployment
with unchanged image SHA/digest. No new database or Mongo credentials were needed.

The shared root-local consumer operator now reuses valid restore evidence;
if it is missing, stale or mismatched and the authenticated backup still
verifies, it runs the existing quarantine rehearsal under the already-held
Atlas lock, verifies the resulting receipt, and continues. It emits only
`IDENTITY_ATLAS_RESTORE_EVIDENCE reused` or `refreshed`. The final admission
before cutover remains read-only. Pending transitions, unsafe receipt files,
invalid backups and failed rehearsals block activation. There is deliberately
no automatic new backup or repair of unsafe custody in this increment.

Install the reviewed operator via the existing `make identity-staging-bootstrap`
procedure before using this behavior. It does not activate a consumer by
itself. Existing live Pawn Action does not need another activation merely
to exercise this code. Confirm its public Identity callback and continue
with the source acceptance/private release workflow.


### Safe activation diagnostics

The shared Atlas root operator retains its nonzero exit status and legacy
`IDENTITY_ATLAS_RADAR_BLOCKED` marker, now with an allowlisted reason code.
Examples: `backup-invalid-or-expired`, `restore-evidence-invalid`,
`consumer-custody`, `active-release-changed`, `image-attestation-failed`,
`connectivity-preflight-failed`, and `candidate-failed-rollback-verified`.
`rollback-unverified-stop` means the journal must be reconciled by an
operator; never automatically retry it. Unknown exceptions produce
`unclassified-stop`. No raw exception messages, provider bodies or secret
configuration are emitted by this diagnostic path.

The standalone read-only effective grants audit reports
`driver-dependencies-missing` if PyMongo or dnspython cannot be imported.
This was observed on A1 during Pawn Action onboarding and is distinct from
an Atlas authentication or permissions failure. No runtime dependency
installation is performed by these changes; the existing signed-image
connectivity gate is unchanged.


### Discover and reconcile the active Identity consumer from the L14

The first config-only reconciliation adapter is Pawn Action. With the reviewed
host wrapper installed using `make identity-staging-bootstrap`, run from a
normal interactive operator workstation:

```sh
make onboard-game PROJECT=pawn-action MODE=identity-reconcile
````

The command uses the existing Cloudflare Access SSH route, a known host key,
and the fixed root-only wrapper; it adds no sudo delegation. The workstation
uses the protected read-only Vault locator by default; an explicit VAULT_OCID
override remains available. The host discovers the current
healthy immutable image and approved mount. It derives the config-only pair
and delegates to the existing guarded operator, which rechecks the release
under its exclusive lock before any transition. If the audience is already
configured, it instead checks the private config against Vault and verifies
all public callbacks and the public SHA; no service recreation or backup
refresh is needed for this no-op. Pending transitions, unknown mounts and
custody or callback drift fail closed. No auto-retry after SSH uncertainty.
The no-op is not a proof of authenticated gameplay or current effective
Atlas grants. The remaining delivery steps still need their own evidence.

This is one phase of the planned full MODE=apply, not full onboarding yet.
Other projects remain ineligible for automatic config-only reconciliation
until their predecessor and successor policies are reviewed. The current
adapter does not provision missing Vault credentials or upgrade the image.


### First one-call apply pilot: provisioned Pawn Action staging

After the existing operator bootstrap and source acceptance/merge, the local
interactive operator can run:

```sh
make onboard-game PROJECT=pawn-action MODE=apply
```

The pilot discovers the exact current source main SHA via the authenticated
GitHub CLI and uses the existing source admission policy to check the exact
main push, CI jobs, Chromium evidence and artifact metadata before any
provisioning or Identity write. The release workflow repeats this admission
independently. If DNS or HTTPS is unavailable locally, it dispatches the protected
bootstrap workflow, which admits only an absent or empty dedicated Pages
project and verifies its locked shell, exact DNS and HTTPS. It waits for the
correlated run and checks local HTTPS before proceeding. An unexpected HTTP
response or ambiguous Cloudflare state stops the operation. It then reconciles
Identity over the existing SSH route (resolving the staging Vault through the
protected locator by default). Only after that succeeds does it dispatch the existing
protected private-release workflow in reconcile mode. The workflow independently
admits the source push and artifact, derives the exact immutable confirmation
from that artifact, and uses read-only Pages inventory to choose an audited
no-op for the exact release or first activation from the known holding shell.
All existing private upload, byte verification, identity, binding and guest
perimeter controls remain mandatory. Unexpected predecessors or failed audits
stop rather than cause a blind redeployment. The staging environment approval
still applies.

This pilot can bootstrap an absent/empty Pages project, create the dedicated
private R2 bucket, and reconcile the independent Pawn Action credential in the
existing staging Vault bundle. Vault reconciliation is serialized with the
existing staging host operations, reuses a valid credential without writes,
and uses a single ETag-conditional update with verified readback if absent.
It does not create an Identity Vault or replace the existing bundle. An unknown
custody workflow outcome stays in the workstation journal and is observed
without re-dispatch. It does not
automatically adopt an ambiguous partially configured Pages state, upgrade an
existing playable release, merge a draft source PR, or provision
other games. The local command now correlates its own workflow request, waits for terminal
success and verifies the required release job and evidence steps. It then
checks local canonical HTTPS for the expected anonymous login response.
Authenticated gameplay still requires a browser check. Do not retry an
uncertain SSH or dispatch outcome blindly. Reusable provisioning phases
remain a separate increment.

R2 verification uses the general read-only inventory credential. A denied
bucket, managed-domain or custom-domain read reports the failing phase and
points to the account and read-only R2 permissions; it does not switch to a
write-capable credential. A denial is not proof that the bucket is absent.


### Correlated completion of MODE=apply

Each apply dispatch includes a new 32-hex request ID in the workflow run
name. The local operator prints the request ID before dispatch, locates exactly
one matching main workflow_dispatch run by the authenticated owner, and
polls that run ID without dispatching again. It rejects ambiguous requests,
rerun attempts, changed identities, failed runs, skipped release jobs or
missing terminal evidence. Discovery is bounded to 180 seconds and completion
to 45 minutes. The exact run URL is printed as soon as it is known. A timeout
or unknown outcome is not permission to retry; inspect that request/run first.

For new `MODE=apply` invocations, a private, locked workstation journal in
`~/.shadowops-onboarding` records the source SHA, request ID and phase before
the SSH and workflow operations. It contains no credentials. After interruption,
the same `MODE=apply` resumes observing the stored bootstrap or release request
without another dispatch. It retains unresolved state when the
request cannot be found, a run fails, or local HTTPS is unavailable. When an
Identity outcome is unknown, the installed host operator can prove the active
consumer, Vault custody, callbacks and absence of a pending transition under
the existing lock without activating anything. Only that proof permits the
stored request to proceed; an inactive or ambiguous consumer remains blocked.
This recovery requires the updated fixed host operator to be installed via the
existing bootstrap. Concurrent invocations, invalid state and unsafe journal permissions
also stop. The journal only covers invocations started after this feature was
installed; the explicit `MODE=resume` remains available for earlier requests.

To continue observing the original request after the workstation is
interrupted, use the exact ID printed as `ONBOARD_GAME_REQUEST`:

```sh
make onboard-game PROJECT=pawn-action MODE=resume REQUEST_ID=<printed-id>
```

Resume observes the correlated run and checks local HTTPS; it does not dispatch
again or rerun Identity. A successful historical run and a current HTTP 401
do not establish that the same release is still deployed. The output therefore
reports the historical evidence separately and marks current deployment and
authenticated gameplay as unverified. If the SSH phase ended before a request
ID was printed, this command cannot determine its outcome; inspect that phase
before taking another action.

`status=verified` means the workflow's protected release/no-op audit succeeded
and the L14 observed the expected anonymous HTTP 401 response at the canonical
HTTPS hostname. It does not claim an authenticated gameplay session. If the
remote verification succeeds but local HTTPS does not, the report retains
remote evidence and exits blocked. Existing manual workflow dispatch modes
retain their previous submit-only behavior. No new cloud credentials or
privileges are introduced.


### Staging Vault discovery

After updating the installed wrappers with `make identity-staging-bootstrap`,
normal `MODE=identity-reconcile` and `MODE=apply` do not require a Vault
OCID in the workstation environment. The workstation uses the existing
staging-environment locator with an ephemeral RSA key, verifies the exact
workflow run and required steps at the observed Infra main SHA, and decrypts
the reference locally. It passes the reference over the existing SSH route;
neither reference nor credentials are logged. An explicit `VAULT_OCID` skips
the locator. Locator failure stops the operation without an automatic fallback.

The host's direct no-argument Instance Principals discovery remains available
for authorized operators. On 2026-12-14 the A1's list call returned HTTP 404;
the explicit reference was successfully verified without activating a
consumer. A 404 alone does not establish its cause. No IAM permissions are
added and no Vault or secret is created by discovery.


### Updating the shared staging Identity image after registered onboarding

If the active mount is a registered game (for example Black Protocol), use
the reviewed root-only operator with the exact current and candidate signed
image pairs, not the legacy local/portal-only upgrade route:

```bash
sudo /usr/local/sbin/shadowops-identity-atlas-project upgrade-registered-image \
  shadowops-black-protocol "$VAULT_OCID" "$OLD_SHA" "$OLD_DIGEST" "$NEW_SHA" "$NEW_DIGEST"
```

Install the reviewed operator first. This operation pins the exact currently
mounted project config and checks every callback, backup/restore evidence and
signed image provenance; it neither changes consumer custody nor rolls forward
another project. If the mount or source differs, stop and inspect.

### Invitation-only central staging registration

This is a central staging Identity policy, independent of game provisioning.
Existing accounts and recovery remain available. Production stays operator-only.
Configure the raw high-entropy invitation once as the protected Infra
environment secret `SHADOWOPS_STAGING_INVITE_CODE` (16–128 printable ASCII
characters, no spaces); never put the code into workflow inputs or Git.

1. Publish and activate the signed invitation-capable Identity image on the
   actual registered staging mount. Enrollment is denied until the invitation
   digest is configured.
2. Install the exact reviewed Infra host readers and obtain a fresh
   `verify-registered-readers` receipt for the active project. Use
   `identity-staging-invite-custody.yml` on main with the receipt's reader SHA,
   file count and live Identity SHA, and `CONFIGURE_STAGING_INVITATION`.
   It writes just the SHA-256 digest to existing scoped Vault custody. Same
   code is a no-op; a different digest requires a separate rotation.
3. On the authorized root host, activate the digest using the same signed image
   (no new consumer, no change to other config fields):

   ```bash
   sudo /usr/local/sbin/shadowops-identity-atlas-project activate-registration-invite \
     "$VAULT_OCID" "$IDENTITY_SHA" "$IDENTITY_DIGEST"
   ```

   The creation-only private config is a fixed registered mount. All prior
   consumer callbacks, shared A1 guards, backup/restore and rollback checks remain.
   If a pending transition or different configured digest is found, stop and inspect.
4. Run `identity-staging-invite-verify.yml` with that exact active SHA and
   `VERIFY_STAGING_INVITATION`. It only uses the existing dedicated `portal_e2e`
   account: existing login, missing/wrong invitation denied, correct invitation
   reaches the duplicate-name guard (no intended account creation), and logout.
   The final receipt contains statuses and source SHA, not any credentials.

### Private R2 delivery: Vite candidate profile (offline expansion)

The Black Protocol immutable private-R2 publisher is the common delivery
system for additional web engines. Do not copy its publisher or fall back to
public Pages assets. The new `private-r2-vite-v1` profile defines source CI
metadata and candidate bytes only: `ci.yml`, job
`Validate private Vite candidate`, tests/build/Chromium/source-package/upload
steps fixed in Infra, artifact namespace from the existing descriptor.
Packages use the same release ID, receipt and manifest algorithm as Godot,
with an exact `index.html` plus bounded, hashed `assets/` files. Every HTML
module/stylesheet reference must resolve to one of those admitted files.
Godot's flat closed filename profile remains unchanged.

Tactics retains its existing locked holding and common onboarding token while
explicitly declaring the Vite release profile. The common object
inventory/upload and Worker compiler understand this profile:
only keys of the selected profile are admitted, uploads remain create-only
with byte-for-byte readback, the Worker pins the exact nested asset set, and
its Vite CSP excludes WASM evaluation and inline scripts. Godot retains its
original CSP, asset list and explicit-export lineage policy; Vite admission
requires the exact main candidate. No publication workflow or credentials
are enabled by this registration: live first/update publication remains
restricted to its already reviewed project. Before admitting Tactics to
those operations, wire the common orchestration and verify the private API
route and backend/persistence readiness. Source CI must never deploy directly.

Tactics uses the existing registered Identity custody transition, including
the hostname-label audience `tactics` (same independent proof as the
existing Godot profile's alias policy, not a second token). The optional
reviewed backend relay declaration is only eligible for this project's
Vite profile, with an exact `tactics-runs-v1` route set and specific
`https://tactics-api-staging.shadowops.dpdns.org` tunnel origin. The shared
Worker checks live user session, same-origin JSON POST, bounded bodies and
then forwards the verified bearer JWT on the exact routes. The already
existing audience service credential signs a short-lived, domain-separated
request receipt (method, path, user-token hash, body hash), not the raw key.
The backend must independently verify both the receipt and actual JWT.
No generic proxy, redirect following, client Authorization or cookies
are forwarded. Invalid origin proof is a 503 dependency error rather than
a spurious user relogin. Only game routes may be exposed by the private
tunnel; health/readiness and source probes stay in the private A1 network.
The declaration permits read-only custody planning and offline packaging;
no live domain, Worker, backend, relay or Identity consumer changes.

The common onboarding workflow also provides a read-only `backend-plan`
mode for the reviewed Tactics descriptor. The existing owner dispatcher
accepts only `/shadowops staging backend-plan tactics-of-matthias <infra-sha> <source-sha>`
on the control issue; both SHAs must still be exact main. The plan checks
the API image's immutable ARM64/AMD64 manifest and GitHub source
attestation, and reports only missing configuration **names** and bounded
custody status. The existing shared Atlas/OCI credentials are used inside
the protected job for read-only inspection; Cloudflare credentials remain
presence booleans. The old per-game GitHub URI secret is no longer needed:
the plan reads the fixed dedicated `shadowops-tactics-staging-mongo-candidate`
Vault bundle, validates the exact database, TLS URI, unique cluster and
readWrite-only Atlas principal metadata, and rechecks custody and source.
It also observes whether the selected Identity proof is present in the
existing staging Vault (not whether active). It does not authenticate to Mongo,
start an operator, confirm live privileges or prove tunnel ownership.
No provider write or publication is authorized by this plan.

The reviewed backend inventory now lives in `config/registered-backends`.
The common `go-atlas-tunnel-v1` runtime contract derives image name,
service/network, Vault bundle name, backend origin, env prefix and private
runtime directory from each registered staging project and audience. No
caller-selected image, path, command, secret name or network is accepted.
Tactics reserves loopback 18083 only (existing shared ports excluded), with
an initial bounded API 350m CPU / 192 MiB and tunnel 150m CPU / 128 MiB.
These are review caps, not live capacity evidence. The generated Compose
policy pins immutable ARM64 images, non-root, read-only, no privileges,
mounts or public published port. API and tunnel receive separate literal
env files from the exact per-project Vault bundle: dedicated Mongo URI,
existing Identity audience service proof and provider-issued tunnel token.
The future host operator starts the API first and verifies loopback
readiness plus exact source SHA before starting its tunnel. The same
functions feed the read-only onboarding plan and the registered host adapter;
they perform no provider writes. A trusted root operator must install the
bounded adapter once; the existing image-upgrade-only sudo rule must not
be expanded into a general remote installer.


### Registered backend host admission (offline contract)

The host adapter will consume only the data from the exact reviewed Infra main.
`project_registered_backend_snapshot.py` fetches the fixed protected main into
a private temporary bare repository, matches the requested revision and reads
only bounded normal JSON blobs from the catalog, registered backend specs and
Identity platform contract. It never checks out or executes the fetched revision;
the already-installed trusted parser validates the snapshot. Symlinks,
executables, unexpected paths and stale revisions are rejected.

Before a **first** deployment, `project_registered_backend_host_plan.py`
retains the shared A1 guard, checks for even stopped containers reserving the
assigned port, conflicting network/project/runtime state, actual ARM64,
loopback bind availability, at least 1 GiB memory left after the configured
API and tunnel limits, and at least 2 GiB free Docker storage. These are
conservative eligibility checks, not a deployment authorization or CPU load
guarantee. Existing registered backends need a separate explicit update and
rollback contract. Recheck under the deployment lock immediately before mutation.

These modules are offline contracts until the reviewed root-owned operator is
installed. No sudoers, host installation, live provider calls, Docker changes,
Vault writes or publication are introduced by this change.


### First registered backend transaction

The reviewed first-only transaction consumes the installed runtime contract,
verified source admission and exact immutable ARM64 images. It does not expose
a CLI or install a privileged entrypoint. Under the future host lock, it checks
admission and capacity before pulling and again before creating new mode-0700
state/runtime directories. The two environment files and generated Compose JSON
are created atomically without replacing existing files, mode 0600. It starts
only the API and waits for exact loopback readiness (no proxies), rechecks the
candidate, then starts the tunnel. It checks tunnel state, API readiness and
candidate again before recording a private first-release receipt. This receipt
does not attest external DNS, Identity, tunnel routing, or game publication.

A failed first attempt stops/removes only its own generated Compose services
and verifies the project is absent before discarding only newly created known
files. No volume or orphan deletion, no recursive removal, and no existing
service adoption. If cleanup cannot be verified it preserves private files as a
quarantine and blocks retries. Updates and privileged installation are still
separate reviewed contracts.


### Root-owned registered backend inspector

The dedicated host entrypoint delegates exactly
`inspect PROJECT INFRA_SHA SOURCE_SHA sha256:DIGEST` to the existing OCI agent
user. The reviewed operator installs fixed
modules in an isolated root-owned library, binds every module and the wrapper
to a local SHA-256 manifest, and refuses mismatched or unexpected installed
files. The read-only inspector verifies that policy before imports and after
observation, under the registered backend lock. The installer checks the exact
reviewed root checkout, protected Infra main, Git tree bytes/modes, and sudoers;
it never runs through OCI Run Command, touches containers or services, installs
packages or updates an existing different policy.

The registered backend descriptor carries the immutable GitHub source
repository ID. Admission verifies the signed OCI bundle against both owner
and source repository IDs, exact source SHA, signer workflow, subject digest
and provenance type; it checks both Infra and source main before and after the
attestation. No GitHub/Docker personal credential, arbitrary URL or command is
accepted. The resulting host receipt confirms first capacity and image
attestation only; Vault, Identity, tunnel ownership, and deployment remain
explicitly unverified. First-release mutation is **not** delegated by this installer. Batch this
bootstrap with the remaining reviewed deployment and Identity operator changes;
do not install merely to run offline tests.


### Root-only first-release binding

The uninstalled root entrypoint also binds the first-only transaction to
`first PROJECT INFRA_SHA SOURCE_SHA sha256:DIGEST`. This operation is
deliberately **not** in sudoers; the provider custody and owner-controlled
dispatch gates must be reviewed before delegation. No invocation is authorized
merely by installing the inspector.

After the signed exact candidate and capacity checks, the root operator reads
only the derived staging runtime bundle name through the existing OCI Instance
Principal and fixed root-private Frankfurt Vault locator. The JSON must be
duplicate-free, bounded, and pass the project/environment/database credential
contract. No caller-supplied Vault ID, secret name, provider credential,
registry login or raw output. It pins the admitted API digest and existing
tunnel image, pulls only linux/arm64, checks OS/architecture and exact API
revision/non-root user without inspecting environment values. The transaction
rechecks the installed reader and current main/source before mutation and before
publication-independent receipt. No new Vault, Atlas, DNS, OCI or Cloudflare
mutation is introduced by this change; deployment is not live until the
controller verifies custody, Identity, and private tunnel ownership.

### Registered backend provider resource ownership

The controller-side `project_registered_backend_provider.py` adapter uses
the existing Cloudflare account and adopted Frankfurt host's staging Vault
and key. It has no standalone CLI or live workflow; the dispatcher must
still bind a protected, serialized controller and the actual prerequisites.
It checks complete exact-name inventories, the zone/account, and the
registered project's fixed tunnel name and flat API hostname. It never
adopts by name. A new tunnel ID must be durably recorded by that controller
before configuring it. Only a proven-owned, inactive, empty tunnel can be
configured; a replay with exact readback does no writes, and conflicting
ingress, existing DNS, ambiguous inventories or missing receipts fail shut.
A lost create response is not permission to adopt or delete a resource.

The tunnel admits only the registered game's fixed routes to the isolated
`api:8080` service, with a final deny-only rule and no private-network
routing. Health, release and readiness stay on A1 loopback. DNS is inspected
but **not created** by this preparation; it belongs to a later verified
activation. The API must still independently verify the signed request and
live user session. Reference: [Cloudflare ingress configuration](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/).

The Vault adapter accepts the exact same per-project validated runtime
bundle as the host reader, derives the secret name, checks exact project tags,
compartment, Vault and key, and creates only when absent. After obtaining
and recording the exact secret OCID, it reads CURRENT for that name and
compares the private bytes without logging them. Replay checks that same
receipt and content; it never creates another version, overwrites, rotates
or deletes a secret. The request-specific OCI retry token is bounded to that
one creation call. References: [OCI Vault SDK](https://docs.oracle.com/en-us/iaas/tools/python/latest/api/vault/client/oci.vault.VaultsClient.html),
[OCI Secrets SDK](https://docs.oracle.com/en-us/iaas/tools/python/latest/api/secrets/client/oci.secrets.SecretsClient.html).

These offline contracts exercise ownership conflicts, incomplete inventory,
failed admission, interrupted receipt persistence, ambiguous configuration
response and repeat readback. The missing Tactics Mongo configuration and
the reviewed controller/host installation remain blockers; no provider
was called and the existing staging holding page and production are unchanged.

### Hash-only provider ownership journal

The uninstalled controller's journal contract uses the existing owner control
issue rather than introducing a new token, storage service or secret per
operation. A resource's raw identifier stays inside the controller process.
The recorded bot comment contains only its domain-separated SHA-256, project,
kind, source/Infra revisions, owner request and workflow run IDs. No tunnel
token, OCI OCID, Mongo URI, Identity proof or bundle bytes enter the issue.

Only the exact protected `project-registered-backend-prepare.yml` workflow
(contract not yet wired) on main, via an original owner-only
`backend-prepare PROJECT INFRA_SHA SOURCE_SHA` request, can record a receipt.
The verified run name is `Registered backend prepare PROJECT REQUEST_ID`.
The journal verifies immutable owner and bot identities, exact issue, run,
request and timestamps, reads the newly recorded comment back before any
next mutation, and rejects duplicate, edited, missing or malformed evidence.
Public comments cannot nominate an owned resource. Pagination is bounded
and incomplete inventories block. Existing receipts remain valid across
unrelated main advances. A deleted receipt does not authorize adoption.

On a subsequent run, the exact filtered provider inventory must match the
recorded hash before the private ID is recovered, with the original scope
and ownership checks repeated. An ambiguous issue POST can be recovered
only by finding and verifying that exact receipt; a lost provider create
with no receipt still requires review. This offline change grants no live
permissions or action dispatch. The protected controller, actual service
credential custody and host readiness remain prerequisites. No production
or staging deployment is part of this test.

### Dedicated Atlas game credential candidate (Tactics pilot)

Use the existing staged Atlas project authorization and shared OCI Vault.
The owner-dispatch command
`/shadowops staging backend-mongo-prepare tactics-of-matthias INFRA_SHA SOURCE_SHA`
is restricted to exact protected Infra main, current game main and its signed
API image, the adopted Frankfurt A1 Vault, and the reviewed locked Tactics
descriptor. It matches the existing staging SRV host to exactly one Atlas
cluster; the existing Identity credentials serve only to anchor that host and
identify existing users whose assignment metadata must remain unchanged.

A new random SCRAM principal has **only** the built-in `readWrite` role on
`shadowops_tactics_staging`, scoped to the one cluster. A create-only separate
Vault candidate is persisted and re-read *before* submitting the user
creation. No existing principal's password or role is changed. Replay adopts
only the exact private candidate and exact role/scope/labels; a conflict or
unverified response blocks. The controller never emits the URI, username,
password, Atlas host, Vault ID or token. It uses no new GitHub secret.

The receipt proves provider metadata and private custody only. Authentication,
effective database privileges, runtime readiness, Identity reconciliation,
and protected R2 publication are separate admission steps. The existing
locked holding shell remains unchanged, and no production resources are
affected. No workflow runs this mutation on PRs.


### Combined staging operator bootstrap: first registered Tactics back end

The owner-only `host/install-shadowops-staging-operators.sh` now installs the
reviewed registered backend operator alongside the Identity and lifecycle-v3
readers. The install is code/policy only: no Docker/Compose invocation,
provider write, runtime secret read, service restart or account operation.
Inspect and first-release may then be invoked only through the fixed root
capability (first is restricted to `tactics-of-matthias`). No update, arbitrary
project first release, shell, caller file or Vault locator argument is delegated.

The root backend operator compares every installed code hash against the
exact reviewed current Infra main without importing fetched code. Runtime
custody is queried by fixed name and the existing root-private Vault locator.
Before first release, the installed Identity project reader proves the exact
registered consumer is active and its private proof matches the backend's
runtime proof; a second read detects drift. No proof, URI, alias or provider
identifier is returned. The signed ARM64 image, host capacity, dedicated
loopback port, generated root-private files, local readiness and tunnel start
still use the existing transactional rollback; public DNS/frontend remain
separate. No backend runtime is started by merging or installing this policy.

### Owner-dispatched backend preparation

`/shadowops staging backend-prepare tactics-of-matthias INFRA_SHA SOURCE_SHA`
uses the existing owner control issue and the common staging credentials.
The workflow checks exact current source and signed multiarch API image;
requires the installed A1 capacity/port admission and independently verifies
the registered Identity audience is active at the observed signed image.
Dedicated Mongo role metadata and private Vault candidate are rechecked.
Only then may it create an absent tunnel, record its immutable hash-only
ownership receipt, reconcile the exact restricted ingress configuration and
create the fixed game-runtime Vault bundle. Recovery adopts nothing by name:
existing resources must match the verified historical bot receipt and exact
bytes. An ambiguous create without durable evidence stops rather than retries.

Each mutation fences current Infra/game main, public Identity release and
unchanged private custody; the provider response and selected proof never
appear in public logs or artifacts. The public ledger has only salted-by-
project resource hashes, source SHAs and GitHub request/run IDs. The tunnel
is configured without DNS, and the runtime is not started. Final metadata
proves only preparation; the first-release controller and protected publication
require independent live evidence.

Once an exact preparation run is successful, the separate owner request
`/shadowops staging backend-first tactics-of-matthias INFRA_SHA SOURCE_SHA PREPARE_RUN_ID`
revalidates the original prepare workflow, its unchanged owner request, and
current source/Infra ancestry. It reuses the same host, Identity and dedicated
Mongo checks but opens the resource ledger read-only: both durable resource
hashes must exist, the exact configured tunnel and token must match the runtime
Vault bytes, and DNS must still be absent. No provider creation or update is
available on this path. One root first-release command starts the API only
following fresh admission and verifies its exact source/readiness before starting
the tunnel. A failure rolls back only this newly-created private runtime;
uncertain outcomes stop for inspection. DNS and authenticated private-R2
publication remain separate steps, never inferred from a green CI result.
