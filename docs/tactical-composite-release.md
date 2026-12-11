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


## Live readback and current-source observation

Run [48739546979](https://github.com/evilsysadmin/shadowops-infra/actions/runs/48739546979)
confirmed the first matching composite tag on 2026-12-11 after deploying
`b73bd849e4b51fc741777b99617ec1763a25852c`. The no-op path now additionally
reports TACTICAL_COMPOSITE_CURRENT when the source SHA is already canonical.
It uses strict exact-main artifact metadata plus the reviewed local Worker
digest; it does not download the archive or establish byte attestation.
A mismatch may be caused by either the artifact digest or the Worker.
Missing or invalid evidence is advisory and does not change planning or
authorize a same-source refresh. Source advancement invalidates the snapshot.
