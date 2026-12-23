# Protected staging portal delivery

The portal at staging.shadowops.dpdns.org is protected by ShadowOps ID.
A green push to main in the isolated portal CI emits the read-only admission
signal. The automatic workflow verifies the exact run, attempt and required
build and browser checks, then rebuilds and seals the admitted SHA. It never
downloads an artifact from the triggering run. Cloudflare and dedicated
synthetic credentials are available only in the final staging publisher step.

The provider's exact protected predecessor receipt is verified with a fresh
synthetic session before publication. The predecessor must be an ancestor of
the source, or the same source with identical sealed manifest. The common
protected publisher uploads once, verifies guest denial, authenticated exact
bytes and logout, and restores the exact authenticated predecessor on failure.
There are no binding writes, public holding upload or apex production releases.

Set repository variable `PORTAL_AUTO_STAGING_DISABLED=true` to skip future
automatic publish jobs while retaining read-only admission. An already-running
deployment must finish safely; do not cancel it mid-write. The separate
`portal-protected-update.yml` workflow remains the reviewed manual recovery path.
Identity is pinned to the tested staging SHA and a new reviewed pin is required
if its live revision changes.

Evidence: `PORTAL_AUTO_ADMISSION_OBSERVED` is read-only, not publication.
`PORTAL_AUTO_PROTECTED_PUBLISHED` includes the admitted CI run/attempt,
source SHA, manifest hash, exact guest/auth checks and synthetic logout.
`PORTAL_AUTO_PROTECTED_BLOCKED` is not a successful deployment. Inspect the
shared update and rollback markers before retrying; never blindly repeat an
ambiguous upload or roll back a foreign canonical deployment.
