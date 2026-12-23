# ShadowOps game delivery — serialized releases

## Normative contract for all games

- CI for PRs may cancel superseded revisions. Deployment is a separate lifecycle.
- A green, exact, immutable main-push candidate is queued per game and target environment. A running release must not be cancelled or discarded merely because game main advances. Preserve queued candidates, do not replace them with a moving main at execution time.
- Use GitHub Actions `queue: max` with a stable resource/environment concurrency group and no running cancellation. It retains up to 100 pending runs and orders by entry into the concurrency group, not commit chronology. Shared mutable resources (OCI host, shared pointers or credentials) keep their additional resource fences. Separate offline PR contracts from delivery locks.
- Admit exact source CI and artifacts again at execution. A candidate may be an ancestor of current protected main, never a divergent/unreviewed commit. A release must advance the verified live predecessor; identical delivery is a verified noop, and an older or divergent candidate must never overwrite a newer active release. Never relax artifact digests, protected environment access, storage budgets, identity, live smoke or rollback gates.
- Pin reviewed Infra code for the whole run. Unrelated project-only changes must not invalidate it. If shared/security/publisher-owned inputs changed, fail closed before mutation or use a reviewed fresh-run recovery; no blind bypass of security fences. After a successful release verify the active source SHA, not merely CI or dispatch.
- Manual recovery remains available. No scheduled deployment polling, no global cross-game cancellation. Keep staging separate from production and preserve each project's protected production promotion contract.

## Migration sequence

1. Pawn Action: pilot exact-source ancestor admission for normal `release`, queued publisher and reviewed unrelated Infra advancement. Update the source adapter to the reviewed Infra pin **after** this PR lands; the old pin does not gain new behavior automatically. The live publisher and two successive queued exact SHA releases must be verified before closing rollout.
2. Football, Snooker, Tactical: the existing shared notification routes select current main at dispatch/runtime; migrate each publisher to explicit exact SHA input and ancestor admission before allowing older signals. Separate PR concurrency from delivery and retain existing security/recovery checks.
3. Star Adventures, Chronicles and Bridge Squad: migrate their distinct delivery/composite/sealed-candidate contracts without changing their authorization or production activation boundaries. Review shared OCI host resource locks together; never isolate workflows that write the same shared resource.
4. Chess Studio and remaining ShadowOps games: inventory actual source CI, protected staging/production workflows, resource ownership and deployed SHA; adopt the same contract with per-game rollout evidence.

For each migration prove: A and B green in quick succession; A can finish when B advances main; B starts only after A releases the environment lock; unrelated Infra changes do not discard A; verified live predecessor advances monotonically; a stale queued candidate cannot downgrade; a relevant security change or unverified live predecessor still fails closed. Record active SHA and deployment receipt.

This policy describes the target, not proof that all publishers already comply.

Pawn Action pre-binding recovery: a normal uncorrelated release that is stopped by an Infra revision fence before binding may queue one fresh reviewed run for the same admitted SHA, provided protected Infra main strictly advanced and source admission passes again. The recovery is event-driven, bounded to one fresh dispatch, and never bypasses the existing mutation gates or retries an uncertain cutover. Correlated operator runs retain their explicit recovery contract. The original failed run is not a release receipt.


Pawn Action notification discovery: uncorrelated normal publisher requests expose the exact source SHA in their run title; explicit operator `request_id` names remain unchanged. The source notifier will expose the exact CI SHA and run ID. A separate trusted source CI completion subscriber may observe both exact notification and publisher inventories, with a single bounded 45-second grace if both are missing. It reuses the same reviewed notifier only when both complete inventory reads show no known signal or request, no ambiguous historical title and no active publisher. This is best-effort recovery of a missing **notifier run**, not exactly-once delivery: a delayed initial dispatch can still race; the serialized publisher's exact-source/no-downgrade and no-op gates remain authoritative. Failed/ambiguous existing signals remain governed by their own bounded retry or operator recovery; a total loss of the source CI completion event is not recoverable with these event-only triggers. No schedule, no provider credentials, no direct release writes. Roll out the exact source notifier title and independent subscriber together after the Infra PR passes and merges.
