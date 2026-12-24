# Staging account lifecycle · backup compatibility (candidate)

This is an offline expand-and-contract step for the staging-only account administration feature. It neither activates an administrator nor changes a running backup, database role, host or restore operator.

## Expand

* Schema 1 and 2 snapshots continue to decrypt and restore into quarantine. A retired native account remains `admin-retired`; its opaque UUID and reserved alias survive, not its credentials, sessions or recovery material. All other accounts return to `restore-review`, with role stripped and version fences incremented.
* Schema 3 adds the dedicated `admin_native_stepup_journal` to the same authenticated, bounded snapshot. Strict validation requires unique nonces, exact staging event fields, valid actor/target subjects, valid transition, positive versions and timestamps. Retirement events must agree with the corresponding disabled terminal account and advanced fences. It carries no password, credential hash, session handle or signing material in the journal.
* Export remains schema 2 unless explicitly selected using `include_lifecycle=True`. A lifecycle-enabled restore must use `require_lifecycle=True`; older snapshot envelopes are refused. The schema 3 restore checks that the journal and other destination collections are empty and inserts only quarantine-safe records in a transaction. The new journal must have its separately provisioned unique non-TTL index before any subsequent management operation.

## Required before activation

Update and test installed backup/restore readers via the existing root-owned reviewed host path. Use separately scoped backup/read and restore principals for the journal, never the web runtime or the account mutation principal. Check both snapshots and operator permissions on a disposable TLS replica; generate a fresh authenticated schema 3 backup and prove a complete isolated restore returning retired accounts as tombstones and the same journal before enabling the mutation route.

Backups are point-in-time. A snapshot taken before a retirement cannot establish that later retirements have been retained. Preserve subsequent immutable lifecycle receipts/journal independently and verify retirement continuity before selecting any older restore point. If continuity cannot be proven, restored accounts remain quarantined and **no account reactivation or management cutover is authorized**. Do not silently use older schema 2 backups after lifecycle activation or merge them into a live database. No real backup execution or restore is authorized by this document.

The host and backup operator still need an explicit versioned migration to opt in to schema 3, preflight and independent restore evidence. This change only supplies the compatibility primitive and synthetic tests; the existing default backup/restore behavior does not opt in.
