# Pawn Action art custody

Owner-provisioned R2 bucket: **pawn-action**. Not the existing executable
release bucket `pawn-action-staging-private`, nor `chess-studio-assets`.
Keep it private: no r2.dev and no custom domain. No public activation is
performed by this workflow.

## First batch: exact Strict v6 Matthias banks

The four current weapon atlases are pinned by full SHA-256, with immutable
destination keys `matthias/strict-v6-polished/<weapon>/<sha256>.png`.
The read-only plan verifies actual original CDN bytes and dimensions.
Publish checks exact account/bucket privacy, hashes all inputs, verifies
existing objects before writing, conditionally creates only absent keys,
and reads all objects back. No delete, overwrite, pointer update or
runtime URL change. The output candidate manifest is evidence, not activation.

After PR review and green main, run the workflow with `inventory` to verify
custody. For `publish`, enter exact confirmation `pawn-action`. The
default credential mode is `cloudflare-token`: reuse the existing staging
`CLOUDFLARE_API_TOKEN` to verify its parent ID and ask the official
[Temporary Credentials API](https://developers.cloudflare.com/r2/api/s3/temporary-credentials/)
for a 900-second S3 session limited to the four exact atlas object keys in
`pawn-action`. The provider returns the access key, secret and session token;
the publisher never hashes the parent token or persists the session.
The parent token must permit R2 object read/write on `pawn-action`,
temporary credential issuance, bucket metadata and both public-domain
surface reads. Inventory success does not prove those object permissions.
The session uses the API's object-read-write permission preset; the copy
implementation still permits only GET and conditional create (no deletes).
No implicit fallback to a broader credential.

Security note: the older executable release publisher's SHA-256 derivation
is the [R2 S3 interoperability contract](https://developers.cloudflare.com/r2/api/tokens/#get-s3-api-credentials-from-an-api-token),
not human password storage (CodeQL alert #44). This art workflow does not
reuse that derivation and does not change or suppress the existing scanner
or legacy release publisher.

Alternatively select `dedicated-s3` and configure the two staging secrets
`PAWN_ACTION_ASSETS_R2_ACCESS_KEY_ID` and
`PAWN_ACTION_ASSETS_R2_SECRET_ACCESS_KEY` from a bucket-scoped object
read/write token. No implicit fallback between modes; permission failures
abort, without exposing credentials. Do not copy secrets into Git or chat.
No credentials are required for the PR plan.

Next: protected route/binding, readback by real native and Web runtime,
then manifest promotion and rollback evidence. Existing shared URLs and
Git enemy atlases remain intact until parity. Further batches migrate
enemy banks, remaining live references, and reviewed crouch-walk/audio.
Never delete a shared source as part of this copy.

Tracking: #1118.

## Reversible crouch-walk staging preview

The four reviewed candidate strips (not the executable release bucket) are
stored under the single immutable version folder `matthias/crouch-walk-v6/<weapon>.png`.
The full SHA-256 pins remain in the verifier and Godot runtime. They are
manually uploaded by the owner; never overwrite existing keys. Different
bytes require a new version folder and new reviewed pins.
Exact candidate paths and byte counts:

- `matthias/crouch-walk-v6/pistol.png` (103104 bytes)
- `matthias/crouch-walk-v6/machinegun.png` (101641 bytes)
- `matthias/crouch-walk-v6/shotgun.png` (104900 bytes)
- `matthias/crouch-walk-v6/panzerfaust.png` (108689 bytes)

The protected Worker serves only those four exact paths under `/art/` on
the canonical staging hostname, with the same live Identity checks as
executables, private no-store headers, no CORS, and no range or write
access. The production Pages deployment config may additionally bind
`PAWN_ACTION_ART_R2` to `pawn-action` only after a fresh private-bucket
inventory. Preview remains unbound. If the optional bucket cannot be
verified, the executable release proceeds without an art binding.
Old one-bucket predecessors remain valid; new binding readback must match
the exact chosen configuration. Godot checks the full content SHA before
decoding, and retains its original animation on any unavailable asset.
No public domain or credential scope changes. Actual authenticated
delivery and in-game visual acceptance remain required.

### Verify crouch candidates independently of executable releases

Run the existing art custody workflow with `action=verify-crouch`,
`credential_mode=cloudflare-token`, and `confirm_bucket=pawn-action`.
It mints a 900-second object-read-only session for the four exact crouch
keys, checks private bucket surfaces before and after the read, validates
PNG dimensions, size, MIME and SHA-256, and writes only a local CI receipt.
No object mutation, release deployment or runtime activation. Dedicated-S3
mode remains explicit; no automatic credential fallback. A missing or
changed object fails the check. A successful receipt establishes custody,
not authenticated Web rendering or visual approval.

## Reversible pistol vertical staging preview

The game review loader in pawn-action PR #96 only requests the exact same-origin `/art/matthias/pistol_vertical_v1.webp` on protected staging. The owner may upload the immutable object to private bucket `pawn-action`, key `matthias/pistol_vertical_v1.webp` (never overwrite). Expected lossless WebP: 2048 × 512 pixels, 485482 bytes, SHA-256 `667071a578515a922df745f03806d939ae6975d20d5a2df756b1029f94cb24f9`. The game checks the digest and exact base bank identity before admission. This route retains existing auth, size, method, no-store and separate binding controls. The crouch-only read verifier and credential scope remain unchanged. No production route or publication is authorized by this change; require reviewed exact-head CI, protected staging reconciliation and authenticated visual verification.

New vertical atlas objects use the flat convention `matthias/<weapon>_vertical_v<N>.webp`. Version changes use a new immutable filename, not a new directory; existing atlas paths are not migrated by this preview.

The original PNG candidate is superseded; no R2 deletion or overwrite is performed. New WebP bytes decode to identical RGBA pixels.

### Pistol vertical v2 color and silhouette review

Owner-uploaded key `matthias/pistol_vertical_v2.webp` (487510 bytes, 2048 × 512, SHA-256 `e4f63a01920be062900e290a868061193a3cc24f5fe510eab9995ce62b1e8fac`). Exact protected route only; v1 remains allowed for rollback. V2 uses a warmer palette, darker armor and a fixed 2% placement-scale adjustment with the same boot pivot. Godot pins matching per-frame muzzle sockets. This is staging-only and does not alter production or the original base bank.

### Pistol diagonal v1 staging preview

Independent immutable owner-uploaded key `matthias/pistol_diagonal_v1.webp` (509542 bytes, 2048 × 512, SHA-256 `425c047ba2f7e98e1d4e5f4903aff2b69c95c1fc7b0ad3ab1809c350d6d31d85`). Exact authenticated route only. Two 8-frame diagonal rows share the horizontal/vertical bank's boot pivot and use pinned per-frame muzzle sockets. Existing vertical v1/v2 keys remain allowed. No production route or scope changes; protected staging visual acceptance remains pending.

## Owner-uploaded original filenames

Owner confirmed the four originals were uploaded to bucket `pawn-action`.
Use `verify-upload` with `confirm_bucket=pawn-action` and `credential_mode=dedicated-s3` (no writes) to check exact bytes, PNG dimensions, bounded
size and privacy from R2 itself. It accepts only the pinned content-addressed
key, `matthias/strict-v6/<original-filename>`, or the original filename at
bucket root, in that preference order. Any existing conflicting copy fails
closed. The receipt records the verified key and digest, not a public URL.
This mode needs the same dedicated bucket S3 credentials (object read is
sufficient); it does not depend on fetching the old CDN during the live step.
Do not delete the original shared or uploaded objects. Serving and runtime
promotion remain separate reviewed changes.
