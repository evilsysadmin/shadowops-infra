# Public Actions artifacts: publication boundary

Infra is a **public** GitHub repository. A protected game, login, staging
environment or runner-secret scope does not make an Actions artifact private.
[GitHub artifact access](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts)
requires repository read access and sign-in; anyone with that public-repo read
access must be assumed able to retrieve artifacts and read logs.

## Policy and gate

- New public artifacts are restricted to deliberately constructed, bounded,
  sanitized receipts (source SHA, digest, status) or synthetic offline QA.
  Never upload credentials, service bindings, actual session state, account
  exports, player data, backups, authenticated traces or real-user captures.
- Release payloads that need private custody must use the existing protected
  private-R2 pattern or an equally reviewed private store, not a public
  intermediate Actions artifact. An integrity seal is not encryption.
- Private data stays in Vault/A1/private storage; GitHub sees fixed redacted
  results. Encrypt a necessary handoff to its verified operator, not merely
  ZIP it. Review logs and failure paths as well as successful uploads.
- Prefer explicitly named files, minimal contents, short retention and
  `if-no-files-found: error` for required receipts. Avoid entire workspaces,
  reports with attached traces, hidden files or unbounded globs.
- For Docker build records, use `DOCKER_BUILD_RECORD_UPLOAD: 'false'` when
  public diagnostics are not needed. This is separate from signed provenance.

The existing inventory is explicit in
[`config/public-artifact-policy.json`](../config/public-artifact-policy.json).
`Infrastructure contracts` checks the actual workflows and local composite
actions, including implicit Docker build records; new producers, widened steps
and stale entries fail until the inventory is deliberately reviewed and updated.
Classifications are review labels, **not assurances about actual ZIP bytes**.
The gate compares declared action inputs, conditions and environment; it cannot
inspect files produced at runtime, third-party action internals, arbitrary
upload APIs, caches or log content. Those need independent review.

## Initial classified baseline (25 December 2026)

- 44 explicit upload steps and two implicit Docker build-record producers in
  160 workflows, scanned against the exact reviewed main source. The existing
  Snooker authenticated capture upload was removed in this change: the pixel
  assertion stays in runner memory, leaving 43 explicit producers in policy.
- `receipt`: declared metadata/evidence paths; validate the producer and
  schema before any expansion.
- `synthetic-qa` / `public-art-transfer`: offline fixtures or public art used
  between build jobs, not user data.
- `encrypted-locator`: the existing RSA-4096 OAEP operator locator; ciphertext
  only, single-day retention. It is not a plaintext Vault identifier.
- `legacy-*`: preserved existing deployment contracts and review debt, not
  authorization for new copies. Four explicit build transfers (Bridge source
  and production preparation, Portal first cutover, Star Adventures protected
  candidate), four remaining live-capture steps, two build-record producers and ten
  other broad evidence/diagnostic declarations merit individual review.
  A legacy classification does not establish a secret leak.

The account lifecycle evidence step uploads only its bounded receipt file;
encrypted backup snapshots and the runtime/backup/restore credentials remain in
A1/Vault. Inspect historical artifacts separately: names, size, source and
retention do not prove all historical contents are safe. If actual exposure is
found, identify affected material, rotate credentials and remove exposed copies
with specific authorization; deletion alone cannot undo a public download.

Do not delete artifacts needed by an admitted release or rollback, disrupt
production trains, or widen existing game migrations. Replace each protected
build transfer with private custody using expand-and-contract and prove
publication/rollback before retiring the old path. Production changes require
a separate reviewed rollout.
