# Tactical ShadowOps: private saves in Mongo (staging)

Status: the edge route and the publisher are prepared and **off**. Merging
creates no database user, secret, tunnel or container.

Browser `/api/tactical/save` → Tactical Pages Worker (live ShadowOps ID check) →
`https://tactical-api-staging.shadowops.dpdns.org/api/save` → save service on
the existing A1 → Mongo `shadowops_tactical_staging.saves`.

The Worker needs `TACTICAL_SAVE_SERVICE_CREDENTIAL` (`tsc1_` + 43 base64url
characters). Without it the route answers 404 and the session never announces
`cloud_save`, so the game keeps saving in the browser. With it:

- only `GET` and same-origin JSON `PUT` up to 512 KiB, never a query string;
- the save belongs to the verified subject; the page must name the same one;
- cookies, caller `Authorization` and caller subject headers never travel;
- 409, 413 and 422 keep their meaning; any other origin failure is a 503.

`edge/tactical-save-relay.fragment.mjs` is the source of the route. The shared
template stays unchanged and `project_identity_worker.py` adds it to Tactical
only, checked byte for byte against `edge/tactical-identity-gate.mjs`.

## Provisioning, in order

Tactical uses the registered staging backend pipeline with its own profile,
`save-atlas-tunnel-v1`. It shares no database, principal, credential, tunnel,
container, port or Vault secret with `tactics-of-matthias`.

1. Get a signed image for the exact current game main: run the game's `api.yml`
   workflow if the last merge did not touch the save service.
2. On the A1, as root, after this policy is on Infra main. Until then the host
   refuses new registered backend operations for every project; running
   containers are not affected.

       cd /opt/shadowops-infra && git fetch origin main && git checkout --detach origin/main
       python3 -I host/upgrade-registered-backend.py "$(git rev-parse HEAD)"

   It proves the installed bytes, replaces library, wrapper and sudoers, and
   restores them if any check fails.
3. On the dispatch issue, one at a time, each with the exact current SHAs:

       /shadowops staging backend-mongo-prepare tactical-shadowops INFRA_SHA SOURCE_SHA
       /shadowops staging backend-prepare tactical-shadowops INFRA_SHA SOURCE_SHA
       /shadowops staging backend-first tactical-shadowops INFRA_SHA SOURCE_SHA PREPARE_RUN_ID
       /shadowops staging backend-dns tactical-shadowops INFRA_SHA SOURCE_SHA FIRST_RUN_ID

   Mongo creates a `readWrite` principal for `shadowops_tactical_staging` only
   and the `tsc1_` credential, both in the staging Vault. Prepare creates the
   tunnel, which exposes `/api/save` and nothing else, and the runtime bundle.
   First starts the container on loopback 18084. DNS is published only if a
   guest gets the save service's own 401 and every private path answers 404.
4. Schedule a daily backup of the `saves` collection and restore it once
   elsewhere. Not implemented yet.
5. Add the credential to the Pages production environment as a secret, then
   publish. The publisher accepts this one extra secret and no other.
6. With a real account: save, reload, open on a second device, sign out, and
   confirm another account cannot see it.

To switch it off, remove the Pages secret and publish again. Browser saves
remain in place throughout.

## First-start recovery

The 28 Dec 2026 first-start attempt
[52407073811](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52407073811)
stopped at the public Identity release observation, after a successful
[prepared-custody receipt](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52405366934).
The phase alone cannot distinguish a pre-start failure from an unavailable
post-start observation, so do not replay the root start blindly.

The registered prepare/first controller now retries only the fixed public
Identity GET on bounded transient transport failures (429, 502, 503, 504,
timeout or connection failure), after 5 and 10 seconds. Each retry of a
release fence rechecks exact owner/source admission. A changed, malformed,
unauthorized or untrusted Identity response is never accepted. This does
not retry any provider write or OCI submission. The first controller emits
fixed command-accepted and exact-root-verified stage markers, with no
provider identifiers or private output. A failed final receipt after a
verified root start still blocks DNS/publication until reconciliation.
The existing read-only backend plan can establish that no active runtime or
reserved endpoint exists before a fresh first attempt; an ambiguous state
must be inspected rather than overwritten.

## Reuse prepared custody across frontend-only revisions

The second real first attempt [52409534247](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52409534247)
stopped at the read-only host preflight with `host-source-revision-changed`:
a frontend-only merge advanced Tactical from `19276fd` to `6a83ef4`.
The original successful preparation is still valid for the same backend
inputs. The independently observed Git ancestry and all eight reviewed
input entries matched, including optional absent Docker ignore files.

The first controller can now accept this exact historical successful
preparation for a Tactical backend-compatible ancestor, using the existing
complete input-tree classifier. Divergence, a changed backend input, an
unverified tree or any other project remain fail-closed. The immutable
proof is cached only within the one workflow invocation; current main is
rechecked. The requested source still needs its own signed image and the
installed host still independently admits exact current main. Tunnel,
Mongo and runtime custody are read back, never regenerated by first.
This is an expand step, not a change to the installed root policy. A later
component-level host admission will eliminate the remaining main-source
race without weakening provenance or requiring a merge freeze.

## Recover a submitted first command without replay

The third first attempt [52411336349](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52411336349)
proved that OCI accepted the command, but ended with
`first-receipt-unverified-inspect`. First was still forwarding root stderr
directly, while the established inspect transport explicitly handles OCI's
possibly missing stderr. The first transport now emits only a finite known
blocked marker or exact success receipt, within the 4 KiB command limit.
Unknown or mixed diagnostics remain unverified.

An owner can recover the exact prior command through the same first-release
workflow:

    /shadowops staging backend-first-observe PROJECT CURRENT_INFRA_SHA ORIGINAL_SOURCE_SHA FIRST_RUN_ID

This is **read-only**. The controller admits the historical owner comment and
completed first run, resolves the fixed A1, lists only bounded command
execution metadata in the original run's time interval, and requires exactly
one matching command. It fetches that command and checks its instance,
original immutable source/digest, reviewed script bytes (legacy or bounded
transport) and wrapper hash before trusting a root receipt. If the unique
authenticated command metadata matches but OCI cannot prove the script bytes,
it reads only finite diagnostic status/exit code and known markers. Such a
result explicitly has command_text_verified=false, never a verified receipt. See the
[OCI read APIs](https://docs.oracle.com/en-us/iaas/tools/python/latest/api/compute_instance_agent/client/oci.compute_instance_agent.ComputeInstanceAgentClient.html).
No new OCI command, Atlas/Cloudflare call, DNS, raw output or provider
identifier is emitted. A historical root receipt does not prove that the
runtime is currently healthy or authorize publication; reconcile current
host state independently. A missing or ambiguous receipt never authorizes
replay.

## Observe existing runtime independently

The recovery preflight
[52412584114](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52412584114)
reported existing backend state, not current live health. Never run first
again against that state. The first historical recovery
[52415976152](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52415976152)
found the scoped command but could not verify its returned command text.
The observer now also recognizes equivalent exact Base64 encodings of the
fixed bytes and SHA-256 checksum, never a mismatch. Recovery
[52417528615](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52417528615)
still found present mismatching text without a checksum. The diagnostic-only
path reports that binding separately, even if the historical output resembles
a successful receipt. That is not independent image or publication proof.

When the existing registered host plan is blocked specifically by existing
Tactical state, it can now issue an independently bounded nonprivileged
loopback observation. The only HTTP requests are credential-free GETs to
127.0.0.1:18084 readiness, release metadata and the anonymous save route.
The result reports booleans for exact readiness, expected source and guest
401 without returning any save, response body, account or credential. This
does not authenticate a user, verify the live image digest, prove an
authenticated restore or authorize DNS/publication. No Docker socket,
root operation, runtime write or new credential is used.

## Registered runtime recovery (candidate; owner upgrade required)

The existing Tactical backend answered its fixed private loopback readiness,
exact source release and anonymous save-route denial in
[52417507207](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52417507207).
Historical OCI recovery
[52421503040](https://github.com/evilsysadmin/shadowops-infra/actions/runs/52421503040)
reported SUCCEEDED/exit 0 with no receipt text and unverified command bytes.
Do not start a second runtime or infer current image identity from those facts.

The registered inspector candidate keeps the same fixed `inspect` operation,
current main, provenance, resource isolation, installed-policy check and
existing host lock. If the first-only plan finds existing state, it can read
the root-private first-release receipt and independently inspect only the
registered API/tunnel's immutable image identity, exact source, ports,
network membership and resource/security settings. The existing Tactics
observer uses the same projection implementation; no new per-game scripts,
sudoers, token, or service-control operation. It returns finite evidence, not
container IDs, private config, credentials or receipt contents. An existing
runtime is **still blocked for first deployment**. Readiness is distinct from
authenticated backup/restore, tunnel ownership and DNS authorization.

**Do not merge this candidate before an authorized installation plan.** The
legacy registered inspector deliberately compares installed policy bytes with
main, so an uncoordinated merge would block it. The existing reviewed
`host/upgrade-registered-backend.py` supports exact predecessor verification,
atomic exchange and rollback; the owner must authorize the narrowly scoped
upgrade, not delegate arbitrary root commands. Existing component control
only admits its established scope, and is not an installer for new root
privileges. After an authorized upgrade, run the existing read-only
`backend-plan` dispatcher against the exact current signed candidate; separate
the new root observation from the independent loopback guest check. No
publication is admitted by either observation alone.
