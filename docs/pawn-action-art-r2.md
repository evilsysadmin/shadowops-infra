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
