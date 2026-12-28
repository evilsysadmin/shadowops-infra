# Pawn Action — dedicated staging domain (pre-publication)

The staging URL agreed for Pawn Action is:

**https://staging.pawnaction.shadowops.dpdns.org/**

This is a subdomain of the existing **shadowops.dpdns.org** Cloudflare zone.
Do not use the misspelled zone shadwops.dpns.org.

## Ownership and isolation

| Resource | Intended owner or value |
| --- | --- |
| Source / Godot Web artifact | evilsysadmin/pawn-action |
| Staging Pages project | pawn-action-staging |
| Dedicated staging DNS | staging.pawnaction.shadowops.dpdns.org |
| Current production legacy Web pointer | Chess Studio owns pawn-slug-godot/current.json |
| New immutable release namespace | pawn-action/releases/<sha256-prefix>/ |
| New mutable release pointer | pawn-action/current.json |
| DNS / Pages / R2 deployment credentials | evilsysadmin/shadowops-infra only |

The current Pawn Action extraction is still a draft. This document and its
read-only inventory are **not evidence that the Pages project, DNS entry,
server-side authentication, release artifacts or public URL exist**.

## Safe next steps

1. Run the offline tests in the PR. Once merged, manually dispatch the
   "Pawn Action · staging Pages DNS preflight" workflow on Infra main.
   It reads existing zone, Pages project, custom domain and DNS; absent
   resources are reported as absent. Any foreign or ambiguous ownership
   fails closed. It never creates or edits resources.
2. Admit a full current Pawn Action `main` SHA using the read-only
   `pawn-action-source-admission.yml` workflow. It requires a green `push`
   Godot CI run with the real Chromium input/lifecycle step (never skipped)
   and two unique, non-expired SHA256-bound GitHub artifacts. A Draft PR,
   green PR-only result or missing visual artifact cannot authorize a release.
3. Establish the staging access policy and apply an appropriate server-side
   access gate before public delivery. Do not imply that a browser-only
   JavaScript flag is authentication.
4. Provision the dedicated Pages project/domain from Infra only after
   ownership and access policies are accepted. Keep the legacy Chess Studio
   version and pointer untouched for rollback.
5. Publish only the new pawn-action/ namespace using bounded R2 credentials,
   verify HTTP/TLS, CORS, browser WASM, game input, exact source SHA, and
   rollback before switching the Chess Studio launcher.

Do not reuse the Football, Star Adventures or Chess Studio Pages projects,
DNS records or mutable release pointers. No additional VM or automatic
promotion to production is authorized by this staging-domain contract.

## Exact-source Web artifact admission (no cloud writes)

After Pawn Action #1 is approved and merged, its **main** CI must pass the
same Godot, keyboard/touch and browser gates as the PR, then upload
`pawn-action-godot-web` and `pawn-action-real-visual-evidence`.
Infra reads only the source GitHub API and refuses an obsolete or non-main SHA.

Manual read-only check (with GH_TOKEN):

```sh
python3 scripts/pawn_action_source_admission.py check <full-current-main-sha>
python3 scripts/pawn_action_source_admission.py verify-archive ./pawn-action-godot-web.zip sha256:<actions-artifact-digest>
```

The ZIP must come from the **admitted run's exact artifact ID**. The byte
digest, entry CRC, file bounds, safe paths and required Godot HTML/JS/WASM/PCK
are verified before any extraction. Recheck the source SHA immediately before
any future Cloudflare mutation; admission is not a distributed deploy lock.

The workflow has no Cloudflare credentials, and **never** creates Pages/DNS,
uploads R2, modifies Chess Studio's legacy pointer, authenticates users or
publishes staging. Release permission, server-side access policy and actual
staging verification remain separate later gates.

## Offline R2 release candidate (no deployment)

The actual Godot Web ZIP can contain a 39.5 MB `index.wasm` and therefore
**must not** be shipped directly as a Cloudflare Pages static file (25 MiB
per-file limit). Stage the large immutable payloads separately in R2.
The future Pages host and server-side authentication gate are not in this
package and must be validated separately.

After exact-main CI admission, download the Web ZIP by the **admitted run and
artifact ID** and verify its **Actions digest**. Prepare the same source bytes
without re-exporting/rebuilding Godot:

```sh
python3 scripts/pawn_action_web_package.py prepare \
  --zip ./pawn-action-web.zip \
  --digest sha256:<admitted-actions-zip-digest> \
  --source-sha <admitted-40-hex-main-sha> \
  --run-id <admitted-run-id> \
  --artifact-id <admitted-artifact-id> \
  --out ./pawn-action-candidate
python3 scripts/pawn_action_web_package.py validate \
  --out ./pawn-action-candidate \
  --source-sha <admitted-40-hex-main-sha>
```

The output is an immutable `runtime/` tree and deterministic
`release.json`. The release digest uses **the same filenames, SHA256 hashes
and file-size hashing algorithm as Pawn Action's Godot bundle publisher**.
Each manifest entry fixes the SHA256, exact size, content type and intended
`pawn-action/releases/<release-id>/...` R2 URL. Oversized Pages assets
are enumerated explicitly. It records the originating CI run, artifact ID
and archive digest as supplied by the admitted source receipt.

This package is **a candidate, not a deployment**: `publishAuthorized=false`,
no `current.json` or public Pages host is generated, and no Cloudflare
credentials are needed. The R2 prefix and legacy pointer remain unchanged.
Before any subsequent live publish, Infra must revalidate the source receipt,
the contents, the storage budget, Cloudflare ownership, access policy and
public HTTPS/browser runtime on the agreed staging hostname.

## Create-once R2 upload, manual gate only

`scripts/pawn_action_r2_immutable.py` is an operator-only uploader for the
existing `chess-studio-assets` bucket. It writes **exclusively** keys under
`pawn-action/releases/<content-digest>/`, never `pawn-action/current.json`
or Chess Studio's `pawn-slug-godot/current.json`. It never deletes assets,
creates buckets or changes DNS/Pages/production.

Cloudflare documents atomic **S3-compatible** `PutObject` writes with
`If-None-Match: *`. The uploader uses that create-once condition rather
than relying on a non-atomic list-then-PUT with the legacy REST API. It reads
the **whole shared bucket inventory**, fails closed on malformed/truncated
results and enforces strict byte limits: 7,000,000,000 bytes total projected
and 536,870,912 bytes under `pawn-action/`; there is no capacity override.
Existing immutable keys must match the manifest's exact size and SHA-256
before any writes. Every newly uploaded object is read back and verified.
Conflicting concurrent writes never overwrite the pre-existing object.

Preview a verified offline release, without dependencies, credentials or
network access:

```sh
python3 scripts/pawn_action_r2_immutable.py plan \
  --candidate ./pawn-action-candidate \
  --source-sha <admitted-current-main-sha>
```

Actual object upload is a **separate, manual-only future operation**. It
requires `boto3`, `GH_TOKEN` with source Actions access, Cloudflare account
ID, and dedicated **bucket-scoped S3** credentials in Infra operator custody
(`PAWN_ACTION_R2_ACCESS_KEY_ID`, `PAWN_ACTION_R2_SECRET_ACCESS_KEY`).
Before opening R2, the command rechecks the exact source main SHA and green
main browser CI + both artifact digests. It additionally requires the exact
`--confirm-immutable-upload pawn-action/releases/<content-digest>` flag.

```sh
python3 scripts/pawn_action_r2_immutable.py apply \
  --candidate ./pawn-action-candidate \
  --source-sha <admitted-current-main-sha> \
  --confirm-immutable-upload pawn-action/releases/<content-digest>
```

**No workflow runs `apply`, and this contract does not authorize running
it yet.** Bucket-scoped S3 keys still have broader bucket access than a
per-object prefix: the CLI restricts its own keys, but actual least privilege
also depends on how Cloudflare credentials are provisioned and kept in Infra.
No dedicated R2 credentials have been provisioned by these code changes.
The inventory-based capacity gate is a preflight, not a global lock against
other unrelated publishers; keep publication serialized by the Infra owner.
Server-side access policy, CDN checks, own Pages staging host, mutable pointer
ownership and rollback remain separate future gates.

## Locked Cloudflare Pages holding shell (not deployed)

Pawn Action's Identity contract is being introduced, but its dedicated staging
consumer is **not yet activated**. Never reuse Football's audience, cookie, signing proof or service
credential. Until the Identity source contract, IdP activation and
server-side token-signature + live-revocation checks are implemented and
verified, the Pages staging host must fail closed.

The canonical-only Worker at `workers/pawn-action-staging/edge.mjs`
responds with a fixed **503 maintenance page** at the home URL, and
HTTP **503** for every game asset, R2 pointer, release manifest, API or
mutation; it deliberately never forwards requests to static gameplay
assets. `/_shadowops/status` returns only
`{"application":"pawn-action","environment":"staging","state":"locked","game_ready":false}`.
Wrong-host Pages preview aliases return 404. Cookie, token and
environment spoofing do not unlock the edge. All responses are noncacheable
and apply restrictive security headers.

The offline, reproducible Pages holding shell is built with:

```sh
python3 scripts/pawn_action_pages_shell.py build --out ./pawn-action-pages-locked
python3 scripts/pawn_action_pages_shell.py verify --out ./pawn-action-pages-locked
node --test tests/pawn_action_pages_shell.test.mjs
```

Output has **only** `_worker.js`, a text-only safe fallback
`index.html` and restrictive `_headers`. Even if the Worker fails,
the static fallback contains no game files, links, secrets or privileged
JavaScript. The offline CI is not a deployed service and the public locked
status must never be confused with playable staging acceptance.

**This change does not deploy Pages, create DNS/projects, upload R2,
modify Chess Studio or provision ShadowOps ID.** Registering Pawn Action's
own Identity consumer, securely binding its proof, and server-side checks
before gameplay delivery are separate future reviewed increments.


## ShadowOps ID: independent staging-only consumer opt-in

The candidate staging audience is exactly `pawn-action` and its only allowed
browser origin is `https://staging.pawnaction.shadowops.dpdns.org`.
No new production consumer is defined. The Identity Go service understands
this audience only from explicitly pinned server-side origin configuration.
A Vault bundle **without** a `pawn-action` consumer continues to deny tokens,
login return and service freshness authorization for Pawn Action.

The operator bundle uses `enable_pawn_action` to create a unique
`soc1_` service proof independently of Football, Chronicles, signing seeds,
database credentials and all other custody fields. Existing bundles are
unchanged unless the operator explicitly dispatches the existing
`identity-staging-operations.yml` **provision** action with
`pawn_action_consumer=enable`; its default remains `preserve`.

**The feature's merge does not provision the Vault credential**, reload
the running Identity service or make the Pages shell playable. Do not enable
the live consumer until the secure Pawn Action edge worker verifies JWT
Ed25519 signatures, pinned issuer/audience, session validity, and the
server-to-server authenticated freshness/revocation response. Review its
workerd tests and origin/CSRF protections first. Never copy the Football
credential or turn off the locked Pages holding shell as a shortcut.

## Prepared independent edge authority (still LOCKED, no deployment)

`workers/pawn-action-staging/identity-gate.mjs` is a staging-only
server-side verification module **not imported by the deployed/packaged
holding shell**. Its `verifyIdentityToken` verifies the Go issuer's
Ed25519-signed JWT via pinned HTTPS JWKS, checks the canonical issuer,
`aud=pawn-action`, UUIDv4 subject, `sv`, exact `jti`, time bounds
(maximum 120 seconds), algorithm and signature. No client-provided JWKS URL,
JWT algorithm, audience, issuer or signing key is trusted.

`authorize` requires the **Pawn Action-specific** server-only
`SHADOWOPS_PAWN_ACTION_SERVICE_CREDENTIAL` and makes a fresh, bounded,
no-redirect HTTPS `POST /api/identity/freshness` for each call. It
requires that the authenticated service's issuer/audience, subject,
session version, JTI, timestamp and the three live-state flags exactly
match. Missing proof, unavailable IdP, revoked tokens, stale responses,
wrong audiences, bad signatures and malformed JWKS are denied. No positive
JWT-only authorization is possible.

`sessionToken` and `authorizeRequest` provide strict canonical-host
and single `__Host-pawnaction_staging` cookie extraction for a future
server-owned session exchange. **No cookie exchange endpoint, session
creation or access to game files is wired yet.** The checked-in
`workers/pawn-action-staging/edge.mjs` still responds with HTTP 503 and
the Pages shell builder still emits only three deny-only files.
CI tests use ephemeral Ed25519 keys and an injected synthetic IdP, never a
real account or secret. The default native fetch transport is also
tested for the `workerd` global receiver contract.

Next separate gates: implement and test host-only Secure/HttpOnly cookie
exchange with strict Origin/CSRF handling, run end-to-end tests under
Cloudflare workerd, provision the consumer's real proof to the
correct edge binding, and only then consider a reviewed rollout. This
module alone does **not** authorize setting `pawn_action_consumer=enable`
or publishing a publicly accessible Pages application.

## Safe session-exchange candidate (still offline, no rollout)

The review-only `workers/pawn-action-staging/session-exchange.mjs`
implements a strict `POST /api/pawn-action/session` handler. It is
**not imported** by the actual deny-all `edge.mjs` or the Pages shell
builder. It does not serve game files or accept secrets from a URL.

The candidate accepts precisely one JSON `token` string (no ambiguous or
duplicate JSON keys), at most 8 KiB. It requires the canonical HTTPS
host, exact matching `Origin`, `Sec-Fetch-Site: same-origin` when
present, JSON content type, POST method and no query/Authorization or
compressed request. It signs nothing and cannot mint tokens. The
existing `identity-gate.mjs` must verify Ed25519, the pinned
`aud=pawn-action`, 120-second expiry and **live** account/session/JTI
freshness for every successful exchange before returning a cookie.

Successful responses set only `__Host-pawnaction_staging` with
`Path=/; Secure; HttpOnly; SameSite=Lax` (no Domain), and a
`Max-Age` no longer than the actual token's remaining life or
120 seconds. The JSON response does not contain the token.
All responses are `no-store`; errors do not echo credentials, IdP
diagnostics or claims. Central logout/revocation is still managed
by the IdP: clearing a browser cookie alone does not revoke it.

The tests run both adversarial Node Fetch/WebCrypto cases and a pinned
Miniflare **4.20260730.0** local `workerd` instance. The latter
checks real Worker request/response and cookie handling against a
synthetic IdP service binding (ephemeral Ed25519 fixture; never real
credentials or external writes), including CSRF and revocation. A
second workerd test executes the unchanged locked Pages shell and
ensures it still denies WASM and all gameplay.

**No Pages/DNS/R2 deployment is performed**, the origin remains locked,
and the Identity staging consumer proof is not provisioned. The next
security gate must review safe activation and integration of this
candidate with the edge, then separately authorize staging rollout;
do not mistake passing offline workerd tests for a live deployment.


## Private authenticated asset delivery candidate (not deployed)

**Important security finding:** The earlier release manifest and
`pawn_action_r2_immutable.py` target the shared
`chess-studio-assets` bucket and public
`https://assets.chess-studio.shadowops.dpdns.org` origin. Serving the
same game there would **bypass authentication on the Pawn Action Pages
host**. Therefore the old uploader's `apply` CLI is now explicitly
**blocked**, before GitHub token or Cloudflare credential access.
`plan` and offline integrity/capacity tests remain available for
audit and migration. Do not run alternate scripts to upload the
protected release into the public shared bucket; existing public
Chess Studio content remains untouched.

A new **review-only** Worker
`workers/pawn-action-staging/private-delivery.mjs` combines the
existing short-lived session exchange with `authorizeRequest` on
each GET/HEAD, performing Ed25519 and an uncached, authenticated
Identity session/JTI freshness check **before any object read**.
It reads only via the Cloudflare R2 binding
`PAWN_ACTION_PRIVATE_R2` from a **separately provisioned private
staging bucket**, pinned by a 16-hex
`PAWN_ACTION_PRIVATE_RELEASE`. It never fetches
`assets.chess-studio.shadowops.dpdns.org`, calls
`env.ASSETS.fetch`, or redirects the browser to a public R2 URL.

The Worker pins the exact nine filenames observed in the admitted
Godot Web release (including `index.wasm`,
`index.audio.worklet.js` and icons) and refuses arbitrary
pointers, manifests, paths, methods and query strings. Streaming
responses support a WASM larger than Cloudflare Pages' 25 MiB
per-file limit without buffering it in the Worker. Assets are
`private, no-store`, use extension-defined content types, and emit
same-origin COOP/COEP/CORP headers for Godot's isolated runtime.
Unknown or missing R2 bindings, bad release IDs, unavailable Identity
or revoked JWTs fail closed without reading an asset.

CI exercises unauthorized requests, public-domain aliases,
CSRF, expired/foreign tokens, direct-CDN bypass attempts,
revocation, R2 exceptions, and large (>25 MiB) streaming with a
**synthetic private bucket and real local workerd**.

**This candidate is NOT the published Pages Worker.** The existing
`edge.mjs` holding shell stays at HTTP 503; its three-file builder
does not include this candidate or any game asset. Before delivery:
provision a dedicated R2 bucket **without r2.dev or custom-domain
public access**, verify effective access denial externally, create
the private-only immutable publisher with source-SHA and integrity
controls, bind only that bucket to Pawn Action staging, complete
authenticated browser gameplay tests, and explicitly review the
cutover/rollback. In particular, merely attaching an R2 binding
to the current publicly accessible shared bucket is not safe.
No credentials, bucket, DNS, Pages project or game release are
created by this PR.

## Dedicated private R2 bucket: ownership preflight (read only)

The **intended future bucket** is exactly `pawn-action-staging-private`
in the existing Cloudflare account; the future Worker's R2 binding must
be `PAWN_ACTION_PRIVATE_R2`. Never point that binding or the publisher
at the existing public `chess-studio-assets` bucket.

The script `scripts/pawn_action_private_r2.py` checks three independent
Cloudflare API facts before reporting `private=true`:

1. The exact bucket exists and is owned by the configured 32-character
   Cloudflare account ID.
2. Its managed `r2.dev` domain explicitly reports `enabled=false`.
3. Its custom-domain inventory is **complete and empty**. Disabled custom
   domains are still rejected, to prevent accidental later exposure.

It fails closed for malformed/partial inventories, the wrong bucket, a
public domain, missing permissions or unknown public-access state.
An absent bucket is `bucket=absent,private=false`, **not** a verified
private bucket. `require-private` exits nonzero unless all checks pass.

Local offline tests and the only planned live operations:

```sh
python3 scripts/pawn_action_private_r2.py self-test
python3 -m unittest discover -s tests -p 'test_pawn_action_private_r2.py' -v

# Only after supplying *read-only* Cloudflare inventory credentials:
python3 scripts/pawn_action_private_r2.py inventory
python3 scripts/pawn_action_private_r2.py require-private
```

The existing `Pawn Action · staging Pages DNS preflight` workflow now
runs these offline tests on PRs and `main`. Manual dispatch on protected
`main` runs read-only Pages/DNS **and** private bucket inventory.
Its optional `require_private_bucket=true` input makes the run **fail**
when the dedicated bucket is absent or unverified. Required permissions
include bucket metadata and both R2 domain read endpoints; the API token
must not grant object write access merely for this preflight.

The actual Cloudflare endpoints checked are:

- `GET /accounts/{account_id}/r2/buckets/pawn-action-staging-private`
- `GET /accounts/{account_id}/r2/buckets/pawn-action-staging-private/domains/managed`
- `GET /accounts/{account_id}/r2/buckets/pawn-action-staging-private/domains/custom`

This confirms the **native R2 public-domain settings**; it cannot prove
that no other user-controlled Worker with a bucket binding proxies these
objects. Before publication, audit Worker bindings, access policies and
DNS routes and test external unauthenticated requests. No bucket is created
or written in this PR, no cloud inventory has been run yet, and the
authenticated delivery Worker remains a non-deployed candidate.

Next gated increment: a **manual create-only** provisioner for the exact
bucket, followed by read-only private admission before issuing **dedicated
bucket-scoped credentials** and implementing an immutable private publisher.
The legacy public uploader's `apply` remains disabled.

## Private R2 create-once provisioner (manual only, no live creation yet)

Cloudflare's R2 create-bucket API is `POST /accounts/{account_id}/r2/buckets`
with a minimal `{"name":"pawn-action-staging-private"}` body. Cloudflare
documents new R2 buckets as private by default, **but this workflow does
not assume that as proof**: it must re-query the dedicated bucket's
managed `r2.dev` setting and custom-domain inventory after creation.

The new `scripts/pawn_action_private_r2_create.py` supports:

```sh
# Safe offline preview, no Cloudflare credentials:
python3 scripts/pawn_action_private_r2_create.py plan

# MANUAL ONLY, when operator has independently checked target account:
# Use the existing Pawn Action provisioning credential in the protected
# staging GitHub environment. No secret values may be written to logs.
python3 scripts/pawn_action_private_r2_create.py create \
  --confirm-bucket pawn-action-staging-private
```

The guarded GitHub Actions entry point is
`Pawn Action · private R2 create-once` in ShadowOps Infra.
PRs and pushes run **offline unit tests only** and have no Cloudflare
secrets. A manual `workflow_dispatch` from the protected `main`
branch, with `operation=create` and exact
`confirm_bucket=pawn-action-staging-private`, is the **only** job path
that may create the bucket. The explicit `diagnose` operation is GET-only.

The operator must configure:

- `CLOUDFLARE_ACCOUNT_ID` — existing exact 32-hex account identity.
- `PAWN_ACTION_PAGES_PROVISION_TOKEN` — filled from the shared `CLOUDFLARE_API_TOKEN` writer,
  also used for Pages and canonical DNS; requires Workers R2 Storage Edit.
  For this create-once operation it authenticates both exact-bucket GETs and
  the single creation POST. It is not a read-only provider credential.
- `CLOUDFLARE_API_TOKEN` — general read-only inventory token, unchanged;
  needed by this workflow only for the explicit two-token `diagnose` operation.
  S3 publication keys remain separate.

The implementation can issue **at most one** Cloudflare write, a
POST creating only the exact new bucket name. It never tries to
modify/remove buckets, toggle public access, attach a domain, upload
files or adjust the shared `chess-studio-assets` bucket.

Safety behavior:

- An absent bucket is the only state in which creation may be attempted;
  a matching already-private bucket returns `already_private` with no
  writes; public or unverified existing buckets are rejected.
- Explicit confirmation, exact account identity and provisioning credential
  checks run **before** any Cloudflare write. The create-specific reader only
  allows GETs for the exact bucket and its two privacy endpoints; redirects
  are refused. Only HTTP 404 with R2 error 10006 establishes absence.
  This narrow application allowlist does not reduce the provider-side scope
  of the provisioning token.
- API conflicts, timeouts, unexpected response/status or ownership mismatch
  **never trigger automatic retries**. An unknown outcome requires a new
  read-only inventory and operator inspection.
- After the POST, read-only privacy checks must prove that
  `r2.dev enabled=false` and the custom-domain list is empty.
  Otherwise the run fails and **must not** authorize any object upload;
  there is no automatic deletion/rollback on an unverified bucket.

**This PR provisions nothing automatically**, and no bucket has been
observed or created live. A verified private bucket is necessary but
not sufficient to publish: the next separately reviewed increment must
introduce a **private-bucket-only immutable uploader** with exact-source
admission, SHA256 readback, bounded capacity and Cloudflare bindings audit.
The public shared uploader's `apply` remains disabled. The locked
Pages holding shell still returns HTTP 503 and the source migration PR
in `evilsysadmin/pawn-action` remains Draft.

## Private immutable release publisher (reviewed CLI; no uploads yet)

The previous generic candidate manifest emitted
`https://assets.chess-studio.shadowops.dpdns.org/pawn-action/releases/...`
URLs, which would bypass server-side authentication if copied into a
public bucket. **Newly generated candidates** now use protected
`https://staging.pawnaction.shadowops.dpdns.org/<filename>` URLs
instead. The immutable physical object keys remain
`pawn-action/releases/<16hex>/<filename>`. Old candidates using the
public URLs are deliberately rejected by the package validator and must
be reproduced from their exact source ZIP before an upload.

`scripts/pawn_action_private_r2_publish.py` provides an offline
`plan` and a **manual-only** `apply`, separate from the disabled
public bucket uploader. It only ever addresses
`pawn-action-staging-private`, and only nine explicitly reviewed
Godot Web filenames are allowed. It is designed for the independently
protected `PAWN_ACTION_PRIVATE_R2` binding; **there is no CDN
fallback**. It does not create a bucket or change domain access.

A private upload requires **all** of these conditions:

- A candidate created by `pawn_action_web_package.py prepare` using
  the exact Actions ZIP digest, source SHA and run/artifact IDs.
- `GH_TOKEN` can read Pawn Action source CI, and
  `admit(GithubReader(...), source_sha)` proves the SHA is **current
  `pawn-action/main`**, with successful Godot export and real
  Chromium gameplay evidence. A draft migration branch is not eligible.
- The provided candidate and every per-file digest are reproduced
  locally, and its visual/source CI receipt matches the verified run.
- The existing `PAWN_ACTION_PAGES_PROVISION_TOKEN` authenticates the
  exact-bucket GET-only inventory used for provisioning; `inspect` proves
  the exact bucket is private, with `r2.dev`
  disabled and no custom domains, **both before and after** the upload.
- A separate, narrowly scoped R2 S3 token is provisioned only for
  bucket `pawn-action-staging-private` as
  `PAWN_ACTION_PRIVATE_R2_ACCESS_KEY_ID` and
  `PAWN_ACTION_PRIVATE_R2_SECRET_ACCESS_KEY`. The S3 endpoint uses
  the exact `CLOUDFLARE_ACCOUNT_ID`, and the script uses the exact
  bucket name on **every** list/get/put request.
- The bucket inventory is bounded, fully paginated and restricted to
  the `pawn-action/releases/` namespace. The projected private
  bucket budget must not exceed **1 GiB**. When the budget blocks an
  upload, the publisher emits `PAWN_ACTION_PRIVATE_R2_CAPACITY`: existing,
  projected and missing bytes, grouped release sizes, and any unclassified
  bytes. This is diagnostic only; the upload still fails before any PUT.
- All existing release-key content is verified with full SHA-256
  readback before a new upload. New writes require atomic
  `If-None-Match: *`, then SHA-256 readback. A concurrent 412 is
  accepted only if the object has the exact expected bytes.
  Connection errors are not automatically retried.

Offline preparation:

```sh
python3 scripts/pawn_action_private_r2_publish.py plan \
  --candidate /path/to/verified-candidate \
  --source-sha <exact-40-character-main-sha>
```

The following is the **operator-only** form, which must not run
until the private bucket and correctly scoped credentials are
independently verified:

```sh
python3 scripts/pawn_action_private_r2_publish.py apply \
  --candidate /path/to/verified-candidate \
  --source-sha <exact-40-character-main-sha> \
  --confirm-immutable-upload pawn-action/releases/<verified-16hex-revision>
```

This does not write `pawn-action/current.json`, does not touch
`pawn-slug-godot/current.json`, does not change Pages or DNS, and
does not unlock the holding-shell Worker. A successful private R2
upload would still require a later, independently approved
`PAWN_ACTION_PRIVATE_RELEASE` binding, session-capable bootstrap
and end-to-end browser acceptance before gameplay can be revealed.

**Release status:** The private bucket was created and verified private
in Infra run 49174314629. `evilsysadmin/pawn-action` PR #1 is still
Draft rather than an admitted current-`main` release. No real R2
upload is performed by this PR or its automatic GitHub Actions jobs.
The `Pawn Action · exact source Web artifact admission` workflow
only executes the new offline publisher tests on PR/push.

## Browser ShadowOps ID bootstrap on the private-delivery candidate (no live rollout)

The *candidate-only* private-delivery Worker now has a browser entrypoint.
Previously an anonymous `GET /` returned JSON 401 with no way to obtain
the server-owned cookie, and the official Identity return path
`/?shadowops=central` was rejected as a query. Both are blockers to
actual authenticated Godot gameplay, despite a green signature/R2 test.

The new `browser-auth.mjs` presents an accessible Spanish login page
on unauthenticated `/` or `/index.html`, and on **only** the pinned
Identity callback `/?shadowops=central`. The page offers the canonical
`https://id-staging.shadowops.dpdns.org/login?app=pawn-action` login
link and loads the fixed `/_shadowops/session.js` from the same origin.
No dynamic input or user-supplied redirect appears in the page/script.
This is a static, uncached, CSP-restricted login surface: no Godot
R2 object is read to render it. Cross-origin IdP credentialed fetches
are permitted by the login page's specific CSP without loosening
COOP/COEP on protected gameplay assets.

The browser script does exactly one automatic attempt, without storing
the JWT in URL, storage, logs or HTML:

1. `POST /api/identity/token` to the pinned IdP with
   `credentials: include`, fixed `{}` JSON body, `no-store`.
2. On an issued token, `POST /api/pawn-action/session` to its own
   origin, `credentials: same-origin`, short JWT in the JSON request
   body. The existing server-side exchange verifies Ed25519 and live
   account/session/JTI freshness and sets a short, host-only
   `Secure; HttpOnly` cookie.
3. Only on successful exchange, `location.replace('/')`. Missing
   account session or Identity outages show a useful status and
   retain the explicit login link rather than looping or exposing
   private objects.

The public bootstrap script is limited to exact GET/HEAD on the
canonical staging host. Other query strings, aliases, cross-host
requests, and query-bearing requests for protected WASM/PCK/JS
remain 404. Every protected GET/HEAD still requires signature and
live freshness before reading the private R2 binding.

Node VM tests exercise browser credential options, success/failure,
no navigation on failed exchange, strict callback parsing, CSP and
denial of game assets. The real-workerd suite exercises anonymous
login, callback, script and protected WASM denial. These tests run
in the Pawn Action Pages DNS/holding-shell workflow.

**Not deployed:** The active `workers/pawn-action-staging/edge.mjs`
continues to return 503 and **does not import** the bootstrap or
protected delivery candidate. No Cloudflare token, bucket, Pages,
DNS or release was changed in this PR. The standalone source
`evilsysadmin/pawn-action` PR #1 still requires human visual
acceptance and an admitted green `main` release. Next acceptance:
test a real browser login and gameplay lifecycle once the private
bucket and trusted staging service identity actually exist.


## Activate the provisioned Pawn Action consumer on the existing Atlas runtime

A successful `provision pawn_action_consumer=enable` is custody only; the live
login check must still pass. The root-only shared Atlas operator now has an
explicit `pawn-action` adapter. It adds only the previously provisioned Pawn
Action proof to a new private candidate, preserves all existing consumers
and Atlas credentials, and requires the same signed image digest and source
SHA on both sides of the transition. It refuses to enable dormant consumers,
change image, overwrite the previous config, or bypass the restore checkpoint.

On the OCI staging host, inspect the active Identity image, source SHA and
mount without printing the secret JSON:

```bash
sudo docker ps --filter label=com.docker.compose.project=shadowops-identity-staging \
  --filter label=com.docker.compose.service=identity --format '{{.ID}}'
# Require exactly one container; substitute its ID below.
sudo docker inspect --format '{{.Config.Image}} {{index .Config.Labels "org.opencontainers.image.revision"}} {{range .Mounts}}{{if eq .Destination "/run/secrets/identity-staging.json"}}{{.Source}}{{end}}{{end}}' CONTAINER_ID
```

Install the reviewed Infra revision using the existing root-owned checkout
and `host/install-identity-staging.sh <exact-reviewed-infra-SHA>` through
operator SSH, not OCI Run Command. Refresh encrypted backup/restore evidence
using the existing reviewed operators if needed. Use the existing staging
Vault OCID, and the predecessor selector matching the observed mount:
`atlas`, `snooker`, `staradvs`, `tactical`, `cyberradar`, or `bridgesquad`.

```bash
sudo /usr/local/sbin/shadowops-identity-atlas-project deploy-project \
  pawn-action "$VAULT_OCID" "$PREDECESSOR" "$ACTIVE_SHA" "$ACTIVE_DIGEST" \
  "$ACTIVE_SHA" "$ACTIVE_DIGEST"
```

The operator verifies the actual active release, independently checks signed
image provenance, existing and candidate connectivity and exact public return
URLs, and recreates only Identity. It rolls back to the exact prior
image/config if the candidate is not verified. Do not retry an unverified
rollback. No new delegated sudo permission, no database writes, and no
DNS or Pages changes are introduced by this operation. If the currently
running image cannot admit Pawn Action, stop and separately review its
image upgrade. After a successful receipt, rerun
`pawn-action-protected-pages.yml` to confirm the public login callback.


### Recover a failed pre-deployment reconciliation

If the exact local Pawn Action release request completed with a binding-step failure after successful private R2 upload/readback, and the protected Worker deployment and final audit were skipped, an operator may explicitly start a new reconciliation with `make onboard-game PROJECT=pawn-action MODE=recover REQUEST_ID=FAILED_REQUEST_ID`. The command verifies the exact terminal first-attempt run and its job/step evidence, requires the matching pending local journal and observed holding HTTP 503, and re-admits current source before atomically recording a new request. The protected workflow must independently reclassify the live holding release and verify all bindings and immutable bytes; this does not repeat custody or Identity activation. Do not use this route after deployment began, for uncertain/active runs, or to repair an unrelated live release. `MODE=resume` remains observation-only; never delete the journal to retry an unknown write.


### Update an existing protected staging release

After the existing release passes a read-only perimeter audit, dispatch `pawn-action-private-release.yml` with `operation=update`, `source_sha` equal to the exact newly admitted current game main, `previous_source_sha` equal to the exact canonical deployed predecessor, and `previous_release` equal to its 16-character immutable R2 release. Leave `confirm_release` empty; the workflow derives the new immutable receipt from its admitted artifact. It audits the old guest perimeter, checks exact old deployment and binding state again before mutation, verifies immutable new bytes, then publishes only the new Worker. No Identity custody, DNS, production or public asset changes. If an update fails after binding or deployment, inspect the live state before retrying; no blind rollback or duplicate write is authorized. The old workstation journal remains historical until a separate reviewed verification/closure operation.

## Private R2 capacity diagnosis (read-only)

Dispatch `pawn-action-private-release.yml` with `operation=capacity`, exact current green Pawn Action `source_sha`, and all confirmation/predecessor inputs empty. It uses the existing serialized protected staging workflow and source admission, proves the dedicated bucket private, lists its entire inventory, and prints `PAWN_ACTION_PRIVATE_R2_CAPACITY` even when over budget. It does not create buckets, upload/delete objects, bind or deploy Pages, or emit a deployment receipt. The report lists up to 64 validated release IDs with byte counts (the complete inventory is always counted); unclassified bytes are never ignored. `hasRequiredFiles` describes names only, not verified content integrity. The report does not determine references, ordering or rollback eligibility and explicitly sets `deletionAuthorized=false`. Do not infer a deletion list from it: first verify the live canonical release, historical deployment/alias references and explicit rollback set; retirement/deletion requires a separate reviewed protected operation. The dedicated private staging limit is 1 GiB; the separate legacy shared/public uploader limits are unchanged.

## Explicit private R2 retirement (staging only)

Proposed retention window: canonical active release plus two verified rollback releases, with space reserved for the next admitted candidate. Historical Pages aliases are deny-only; retiring their R2 release also intentionally retires the ability to roll back to those old deployments. Do not select rollback IDs by lexical digest order, object age alone or unverified deployment history. Select the two rollback IDs and exact obsolete IDs from reviewed successful cutover receipts, and keep unclassified or uncertain objects. Do not perform out-of-band writes to this bucket while the serialized workflow is running.

1. Dispatch `operation=retention-plan` with current green `source_sha`, two comma-separated `retain_releases` IDs, exact comma-separated `retire_releases` IDs and no confirmation. The plan audits the current canonical deployment and historical aliases, proves privacy, validates retained runtime file presence and inventories the entire bucket. Check every named retired release, reclaimed bytes, resulting capacity and the plan's `sha256:` confirmation. File presence is not a fresh rollback integrity or authenticated gameplay test.
2. If the plan is correct, dispatch `operation=retention-apply` with exactly the same inputs and `retention_confirmation` copied from the plan. No other operations are authorized. It re-admits the exact candidate and recomputes the plan, fences the canonical deployment and private bucket, deletes only explicitly enumerated keys (never prefixes), and verifies the exact remaining inventory and unchanged canonical perimeter. Any changed inventory, identity, insufficient space, unknown object within a selected release or uncertain delete stops; obtain a fresh plan rather than retrying blindly. A partial failure may have removed some approved obsolete keys and requires inspection.
3. After successful retirement, dispatch `operation=release` for the still-current green source SHA. No automatic retry or rollback is implicit in retirement.

The 1 GiB private staging cap stays enforced. These first cleanup operations are explicitly reviewed and manual, not a timer or lifecycle rule. Automatic release-time retention requires a subsequent reviewed policy that derives its rollback set from durable verified receipts, not from guessed age or digest ordering.

### Cleanup independent of pending game builds

Use `cleanup-plan` then `cleanup-apply` when retiring known obsolete releases without reserving a specific new candidate. Here `source_sha` is the exact **currently deployed** game source SHA from the audited canonical Pages deployment, not current game main. All other retention inputs and explicit confirmation rules remain unchanged. The same serialized protected workflow fences the live deployment, verifies privacy and explicit rollback IDs, confirms the exact complete inventory and approved object keys, and verifies remaining inventory. No candidate is downloaded or uploaded, no source admission is bypassed for publishing, and no deployment is performed. The receipt has `mode=cleanup-only`, `candidateRelease=null`, `availableBytesAfter` and `publicationCapacityVerified=false`. A changed live deployment or inventory invalidates the plan; a merge that has not deployed does not. Do not select unpublished or unverified objects for retirement; select exact obsolete IDs from reviewed historical successful deployment receipts. Actual next release capacity and current-green source checks still occur independently in the normal `release` operation. The existing candidate-bound `retention-plan` / `retention-apply` operations remain available.

### Cutover receipts for future retention

Actual protected cutovers (not prepare, cleanup, no-op release, standalone audit or Worker refresh) preserve a small immutable GitHub Actions artifact `pawn-action-release-receipt-<run-id>-<attempt>` after the successful canonical/alias audit. It binds the admitted source artifact, exact runtime keys/sizes/SHA256, canonical deployment, audited guest perimeter, and known immediate predecessor where available. It carries no credentials or runtime bytes and does not claim authenticated gameplay or authorize deletion. Artifacts request 90-day retention, subject to repository policy; missing/expired receipts are not permission to guess. A future automatic retention consumer must authenticate exact producing workflow, successful run/attempt/job, source lineage and current live anchor before selecting a rollback set; legacy/untracked objects remain manual-review only. If receipt creation/upload fails after deployment, treat that as missing evidence, not proof that the cutover did not occur: inspect live state before retrying. No automatic deletion or new schedule is enabled.


### Receipt selection preview (offline prerequisite)

The pure `pawn_action_retention_selection.preview` helper validates receipt shape, exact anchor, contiguous predecessor lineage and inventory keys/sizes. Protects active, two immediate rollbacks and candidate. Suggests only oldest evidenced complete releases needed for capacity; excludes unknown or mismatched releases and rejects insufficient evidence. No approval token, provider calls, deletion authority or release integration. Producer authenticity and fresh live audit must be established separately. Existing manual retention remains unchanged.


### Authenticated receipt reader (read-only prerequisite)

The `pawn_action_receipt_provenance.read_receipt` helper binds an exact Infra Actions run, current attempt, pinned workflow identity, reviewed producer ancestry, successful release job and cutover/receipt steps to one unexpired artifact. It verifies ZIP size/digest, bounds and validates the sole JSON member, checks payload producer identity and rechecks the run against reruns. Authenticated requests stay on api.github.com; signed artifact downloads receive no token. No release integration or deletion authority yet; source lineage, current live audit and inventory/rollback verification remain independent gates. Older releases without receipts stay manual-review only.


### Authenticated retention diagnostic

Dispatch `operation=receipt-preview` with exact current green `source_sha`, no confirmations or retain/retire inputs. It uses the serialized staging workflow, source admission, private inventory and audited live anchor. Under capacity pressure it checks a bounded window of 24 successful main dispatches, authenticates available current-attempt receipt artifacts and verifies strict source ancestry before selection. The report never authorizes or performs deletion and never returns a confirmation. When it can suggest retirement, it first streams SHA256 readback of the active release, both immediate rollbacks and every proposed obsolete release against authenticated receipt metadata. The total selected readback is separately bounded to 512 MiB (or the lower configured private staging budget); missing or changed bytes block the proposal. Capacity-ok or insufficient-evidence results do not perform unnecessary content readback. Missing active/two rollback receipts returns manual-review-required; older expired/untracked objects remain untouched. Rechecks privacy, live identity, inventory and candidate admission before returning. Normal release and explicit retention/cleanup workflows remain unchanged. The bounded window is not exhaustive history.


### Capacity headroom and storage efficiency

The observed 2026-12-17 capacity refusal was caused by the internal 512 MiB budget, not a provider quota: 507,107,521 existing bytes plus a 42,337,936-byte admitted candidate. Each immutable Web release currently stores its own nine runtime objects, even when individual files are unchanged. The dedicated staging budget is now a bounded 1 GiB to give the receipt-backed retention migration room; the account-wide Cloudflare billing allowance is shared across buckets and is not guaranteed by this per-bucket limit. Privacy, exact source admission, SHA256 readback, conditional PUT, serialized deployment and explicit deletion authorization are unchanged. No public/shared budget is raised.

Capacity reports include candidate bytes, post-publication headroom, and an estimate of additional full releases of the same size (null for cleanup-only operations). A successful publication preflight logs PAWN_ACTION_PRIVATE_R2_HEADROOM at 75% projected utilization or fewer than four estimated additional full releases. This is diagnostic only, never automatic deletion. Hard-cap violations still fail before writes. The intended steady state remains active plus two verified rollbacks and one admitted candidate, rather than filling 1 GiB. Keep legacy objects under reviewed cleanup; never infer that absent receipt evidence makes them disposable. Future storage optimization should measure SHA256-equal payloads across receipts before introducing shared content-addressed runtime objects and reference-aware GC. Do not change runtime URL/access contracts or expire live/rollback objects by age alone.


### Two-release staging retention policy

Keep the canonical active release and its immediate verified rollback in steady state; the candidate is temporary until a successful audited cutover. At the observed ~40.4 MiB per release this is ~81 MiB steady state and ~121 MiB during publication. The 1 GiB cap is a safety ceiling, not the retention target. Do not use age-based R2 lifecycle rules for deployment data. Explicit cleanup and retention operations accept either one verified rollback ID (normal policy) or two (optional extra rollback). Existing plan confirmations still bind the exact inventory and retained IDs.

New read-only `receipt-cleanup-preview` dispatch requires the exact **currently deployed** source SHA, no candidate download, no confirmations, and no operator-supplied retirement IDs. It authenticates the active and immediate predecessor receipts and strict source ancestry even when capacity is available, selects older complete matching receipts in lineage order, bounds the SHA256 readback batch, and checks privacy/live anchor/inventory again before returning. It never authorizes or performs deletion. Legacy/untracked, altered or ambiguous releases remain untouched; missing active/predecessor evidence requires manual review. Use the resulting reviewed explicit IDs with `cleanup-plan` and `cleanup-apply`. The existing pressure-only candidate diagnostic retains its conservative two-rollback behavior for compatibility; automatic post-cutover deletion is not yet enabled. No changes to public assets or historical aliases.


### Automatic post-cutover retention

A normal serialized `release` update performs the two-release policy only after the canonical audit and exact receipt artifact upload succeed. It rebuilds the current receipt from the admitted local package and audit (the current run is not yet a completed historical producer), authenticates older successful receipt attempts, verifies contiguous main ancestry and checks live deployment identity and private bucket state. The active and immediate predecessor plus each selected obsolete release receive bounded SHA256 readback. The reviewed workflow policy supplies the authority for exact inventory-bound deletion; no caller-provided retirement IDs, wildcard deletes or expiry rules are used. Recheck the reviewed Infra revision, canonical fence, privacy and inventory before writes. An uncertain delete stops; never blindly retry. Missing rollback evidence defers cleanup. A cleanup error is surfaced separately as a warning after a successful cutover so the deployment receipt remains usable; inspect inventory, not redeploy, to recover. Historical releases lacking authenticated receipts remain manual-review only; steady-state two-release retention applies to the evidenced chain after the legacy backlog is cleaned. No changes to public assets, Pages aliases, DNS or Identity.


### Bounded fresh-run recovery on reviewed Infra advancement

A normal uncorrelated `release` that fails at one of the reviewed-Infra fences before binding, with the binding step skipped, may automatically enqueue one fresh run. The recovery job verifies a strictly newer protected Infra main revision and re-admits the **original** exact green game SHA, even if game main advanced. It uses only Actions write and source read capability, never Cloudflare write credentials. The new run joins the existing serialized queue and repeats all gates on its own pinned Infra revision; it cannot downgrade a newer active release. `recovery_attempt=true` prevents an automatic retry of the recovery itself. Same-revision failures, explicit operator-correlated operations, uncertain binding or deployment, or missing evidence remain manual. The failed original run stays failed; a recovery request is not a cutover receipt. No scheduled polling or blind retry of an ambiguous dispatch. This recovers the observed Infra-race failure; missing initial source notifications are a separate reconciliation concern.

Read-only explicit `cleanup-plan` and `retention-plan` run against their immutable reviewed main checkout even if Infra merges advance main after dispatch. The live canonical anchor, private bucket and exact inventory checks remain mandatory. Apply still requires current reviewed Infra main, exact inventory-bound confirmation and live guards. Automatic retention continues to fail closed on unreviewed changes and reports revision-fence failures separately without retrying uncertain deletes.
