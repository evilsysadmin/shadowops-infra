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
