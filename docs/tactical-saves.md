# Tactical ShadowOps: private saves in Mongo (staging)

Status: the edge route and the publisher are prepared and **off**. Nothing in
this change creates a database user, a secret, a tunnel or a container.

Browser `/api/tactical/save` → Tactical Pages Worker (live ShadowOps ID check) →
`https://tactical-save-staging.shadowops.dpdns.org/api/save` → save service on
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

## Remaining operator steps, in order

1. Create a Mongo user with `readWrite` on `shadowops_tactical_staging` only.
2. Generate the `tsc1_` credential. Store it and the Mongo URI in the staging
   Vault; never in GitHub text, logs or the repository.
3. Create a tunnel for `tactical-save-staging.shadowops.dpdns.org` that exposes
   `/api/save` only. `/readyz` stays on loopback.
4. Load the ARM64 image produced by the game's `save-image-ci` workflow,
   checking its receipt, and start `server/compose.staging.yml` (loopback 9280).
   Check port 9280, memory and disk on the A1 first.
5. Schedule a backup of the `saves` collection and restore it once elsewhere.
6. Add the credential to the Pages production environment as a secret, then
   publish. The publisher accepts this one extra secret and no other.
7. With a real account: save, reload, open on a second device, sign out, and
   confirm another account cannot see it.

To switch it off, remove the Pages secret and publish again. Browser saves
remain in place throughout.
