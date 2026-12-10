# Immutable release promotion — proposed staging contract

Refs #889. Exact-head admission protects provenance but ties publication to a moving integration branch. Under rapid merges no candidate survives long enough to finish the publisher.

## Separate integration from promotion

1. Source main push CI validates and uploads an immutable SHA-bound artifact.
2. Infra selects the closest recent green ancestor of current main, strictly forward from the trusted canonical deployment. Source main may advance while the candidate is admitted.
3. Infra validates the exact push run, repository, all required successful jobs and steps, artifact run provenance, digest and budget. No PR artifacts or source execution in the privileged publisher.
4. A future serialized per-project publisher pins the admitted SHA/run/artifact/digest, verifies the archive, reobserves canonical and source lineage immediately before writes, and rejects rollback or divergent history. A newer canonical must never be replaced by an older candidate. Explicit rollback is a separate reviewed path.
5. Verify the exact candidate SHA after publication and record both candidate and observed source head. Main advancing is lag, not a deployment failure. If no eligible candidate exists, wait without mutation.

## Scope of the first PR

The planner is read-only and always emits publish_authorized=false. It requires an existing canonical SHA supplied by a trusted future caller, strict metadata policy, bounded recent successful run inventory, and explicit ancestry evidence. Existing exact-main admission and all publishers are unchanged. It does not cover first activation, rollback, artifact expiry recovery, or deployment leases.

Next: shadow observation against real canonical metadata, then a reviewed Tactical-only publisher integration. Recheck current trusted Infra revision; keep existing package, Identity, DNS, guest-denial and exact deployed SHA gates. Add end-to-end race tests and a bounded candidate age/security revocation policy before automatic promotion. No changes to other games until validated.
