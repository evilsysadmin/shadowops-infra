# Staging owner dispatcher – read-only pilot

Disabled by default. After review and green main CI, create/open a dedicated issue
as repository owner (prefer lock conversation to collaborators) and set repository
variable `SHADOWOPS_STAGING_DISPATCH_ISSUE` to its issue number. No secret, PAT,
A1 or production permission is needed. The issue/comments may be public:
never put credentials or sensitive data in them. Removing the variable disables
new dispatches; it does not cancel already admitted jobs.

Only a newly created comment by the fixed numeric owner on this exact owner-created
open issue in this exact repository allocates a runner. Other issues, PRs,
collaborators, edited comments and reruns do not admit an operation. Untrusted
comments may still appear as skipped Action runs, not execute a job.

Command (exact single line, current reviewed main and observed Identity SHA):

    /shadowops staging identity-probe <infra-sha-40hex> <identity-sha-40hex>

The dispatcher revalidates the live issue/comment and current main, uses its
short-lived GitHub token only to dispatch the fixed probe workflow on main.
The probe has contents:read only, receives no environment secrets, checks its
own exact checkout and reads the public staging Identity release (no redirects).
Correlate the comment ID with run name and the exact `STAGING_DISPATCH_PROBE_OK`
receipt. If dispatch acknowledgement is ambiguous, inspect that run name before
submitting another comment. Do not retry POST automatically.

This is not a generic workflow launcher or a privileged A1 channel: no caller
can specify workflow file, shell, target host, Git ref or arbitrary inputs.
No mutations until the actual owner identity and dispatch chain are proven, a
separate reviewed operation is added, and its own authorization, idempotency,
serialization, signed source and rollback contracts are preserved.
