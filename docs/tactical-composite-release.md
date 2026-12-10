# Tactical composite deployment identity (observation phase)

Refs #919. The existing immutable source SHA remains the Cloudflare commit
hash and all promotion/guest/protected checks stay authoritative. A normal
successful publish now also attaches a deterministic commit message:
`shadowops-release-v1:<64 lowercase hex characters>`.

The digest is SHA-256 over canonical sorted compact JSON containing schema,
application, environment, source SHA, source artifact digest and reviewed
Worker SHA-256. It is calculated only after the package verifier checks the
actual prepared bytes and Worker against the reviewed Infra source. The
Cloudflare Pages API exposes deployment_trigger.metadata.commit_message and
Wrangler accepts --commit-message; see
https://developers.cloudflare.com/workers/wrangler/commands/pages/ and
https://developers.cloudflare.com/api/pages/methods/get/.

An advisory bounded GET-only observer re-verifies the local package and
compares that tag against the canonical successful clean production direct
upload with the expected game SHA. Preview, missing, malformed or mismatched
metadata is not accepted. The observer never grants publish authority or logs
arbitrary provider metadata. This phase measures actual provider round-trip
behavior; it does not change planning, permit same-source refresh, or replace
the existing canonical SHA receipt.

Commit metadata is supplied by the publisher, not a provider-computed digest
of the uploaded Worker. It is evidence of the trusted publisher's intent,
not independent runtime attestation; a different writer could forge it.
Before using it for reconciliation, require controlled writer custody,
validated live readback and a separately reviewed migration and same-source
refresh contract. The authenticated release manifest can corroborate package
identity when the canary is provisioned. Do not equate that manifest alone
with independent Worker byte verification.
