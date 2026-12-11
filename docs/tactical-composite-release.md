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


## Same-source Worker refresh eligibility

The offline planner in tactical_worker_refresh.py accepts only strict
exact-current-main source admission, a successful original run within the
48-hour promotion window, and a marked canonical deployment with a pinned
deployment UUID. The previous reviewed Worker digest must reconstruct the
canonical composite using the identical admitted artifact digest. A new
reviewed Worker digest produces the target composite. Missing prior
evidence, rebuilt artifact drift, source advancement or canonical replacement
(including replacement with the same tag) blocks selection/revalidation.

This contract is not yet invoked by the publisher. It produces no write
authority, does not verify archive bytes and does not attest served Worker
bytes. A later workflow integration must resolve the previous Worker digest
from a trusted publication receipt, verify the ZIP, fence Infra revision,
recheck the pinned plan before writes, and require the target canonical
receipt. Do not select prior Worker digests from untrusted input or guess
from an arbitrary mismatch. No same-source refresh is automatically enabled.


## Retained publication evidence

Following verified publication and guest denial, the existing protected job
reverifies the package and reads the canonical deployment UUID and composite
tag. It retains a small JSON receipt under the run/attempt-specific artifact
name tactical-composite-receipt-RUN-ATTEMPT for seven days. The receipt binds
source SHA, admitted source run/artifact IDs and digest, reviewed Worker
digest, Infra SHA/run/attempt, and canonical deployment ID/tag. No secrets
or provider response payloads are retained. Recording/upload failures are
advisory and cannot trigger publication.

Before consuming receipts for refresh, a future reader must independently
verify the successful trusted Infra main workflow/run/attempt, unique artifact
provenance and digest, bounded archive and exact schema, and current canonical
deployment ID/tag. It must reject stale or absent receipts and verify the
reviewed Worker at the recorded Infra revision; an arbitrary JSON artifact
or matching tag is not sufficient. No receipt is used to authorize writes yet.


## Pinned receipt consumer

The read-only tactical_composite_receipt_consumer.py contract verifies a
specific Infra run and attempt against trusted main lineage, successful
publisher job and required steps, unique unexpired receipt artifact and
its ZIP digest. It accepts exactly one bounded JSON entry and rejects
duplicate keys and unexpected fields. Independently retrieve the Worker
source at the immutable Infra revision and reconstruct the canonical tag
with strict current source proof. The receipt must match that evidence and
the canonical deployment UUID exactly.

This module accepts injected authenticated GET and bounded artifact download
functions; live transport and automatic receipt discovery are not yet wired.
It returns only a prior reviewed Worker digest, not permission to publish.
The refresh planner still enforces the original 48-hour source CI window,
canonical revalidation and identical source artifact; the publisher must
verify archive bytes and the Infra fence before any writes.


## Live receipt discovery

On a normal source-current reconciliation, before admission or provider
writes, the workflow uses its existing Infra actions/contents read token
and separate Tactical source read token to discover a receipt among the
latest eight successful main publisher runs. Every candidate must pass the
independent receipt consumer. The Infra reader allows only fixed repository
GET routes, bounds each response and archive on disk, limits command time,
and never prints provider payloads or credentials. Source, canonical
deployment and Infra head are rechecked after successful validation.

TACTICAL_COMPOSITE_RECEIPT_DISCOVERY reports receipt-validated or
receipt-not-found, always publish_authorized=false. A missing receipt,
rerun ambiguity, older deployment outside the bounded inventory or failed
evidence request is inconclusive, never a reason to publish. The observation
uses only the latest attempt of each listed run. This remains advisory until
real receipt retrieval has been demonstrated and the refresh write path has
been separately reviewed.


## Verify a deployed receipt while source main advances

The existing manual verify mode can audit a specified still-canonical source
SHA even when Tactical main advances. For example, from an authenticated
operator terminal:

```sh
gh workflow run tactical-staging.yml -R evilsysadmin/shadowops-infra --ref main \
  -f mode=verify -f expected_sha=FULL_DEPLOYED_SOURCE_SHA
```

This first checks guest denial and exact canonical SHA, then validates the
receipt against immutable source CI/artifact evidence and verifies that the
source is still an ancestor of main. Canonical deployment identity and source
lineage are checked again after receipt discovery. The observer remains
advisory; inspect TACTICAL_COMPOSITE_RECEIPT_DISCOVERY for the actual result.
It cannot publish or grant refresh authority. Automatic source-current
observation retains strict exact-main admission. Do not use a historical
receipt audit as a substitute for same-source refresh eligibility.


## Same-source Worker refresh in the existing publisher

After a source-current reconciliation reports a composite observation failure,
the existing admission step may select a same-source refresh. It independently
requires a marked canonical deployment, exact current main source admission,
an identical artifact digest, an independently verified prior publisher
receipt, and the reviewed Worker digest. A missing receipt, a matching
composite or ineligible evidence cannot authorize a refresh. The selected
plan pins the canonical deployment ID/tag and source proof, preserves the
48-hour CI age window, and is revalidated at both existing package/upload
fences. The existing Infra revision fence remains mandatory.

Refresh uses the same verified ZIP, package checks and protected upload
adapter. It requires the already-owned private project and existing
production-only secret binding metadata; it skips project provisioning,
secret rebinding and domain writes. Metadata does not attest the secret
value or freshness; credential rotation remains a separate operation.
The existing public Identity, guest denial and exact SHA checks remain
mandatory. Postflight must observe a new canonical deployment ID with
the exact target composite tag, or the workflow fails. Verify-only mode
does not select refresh or acquire publication authority.

The first live automatic receipt validation was observed in run
48773226888, with receipt-validated, checked=1 and publish_authorized=false.
This establishes consumer operation, not a live same-source refresh.
A real reviewed Worker change with an eligible source and retained receipt
is still needed to demonstrate the new path. Authenticated session
continuity is tracked separately in #889.
