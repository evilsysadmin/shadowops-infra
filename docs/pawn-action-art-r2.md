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
custody. For `publish`, enter exact confirmation `pawn-action`. Configure
the two staging environment secrets `PAWN_ACTION_ASSETS_R2_ACCESS_KEY_ID`
and `PAWN_ACTION_ASSETS_R2_SECRET_ACCESS_KEY` from an object read/write token
scoped only to this bucket. The existing read-only Cloudflare inventory
credential must have permission to verify bucket metadata and both
public-domain surfaces. Do not copy secrets into Git or chat.
No credentials are required for the PR plan.

Next: protected route/binding, readback by real native and Web runtime,
then manifest promotion and rollback evidence. Existing shared URLs and
Git enemy atlases remain intact until parity. Further batches migrate
enemy banks, remaining live references, and reviewed crouch-walk/audio.
Never delete a shared source as part of this copy.

Tracking: #1118.

## Owner-uploaded original filenames

Owner confirmed the four originals were uploaded to bucket `pawn-action`.
Use `verify-upload` (no writes) to check exact bytes, PNG dimensions, bounded
size and privacy from R2 itself. It accepts only the pinned content-addressed
key, `matthias/strict-v6/<original-filename>`, or the original filename at
bucket root, in that preference order. Any existing conflicting copy fails
closed. The receipt records the verified key and digest, not a public URL.
This mode needs the same dedicated bucket S3 credentials (object read is
sufficient); it does not depend on fetching the old CDN during the live step.
Do not delete the original shared or uploaded objects. Serving and runtime
promotion remain separate reviewed changes.
