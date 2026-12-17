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
`CLOUDFLARE_API_TOKEN` through the same verified, in-memory S3 credential
derivation as the private release publisher. The token must have R2
object read/write permissions on `pawn-action` as well as bucket metadata
and both public-domain surface reads. Read-only inventory success does
not prove object permissions. The publisher never changes those permissions.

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
