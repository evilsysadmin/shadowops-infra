# Staging owner dispatcher – fixed operations

Disabled by default. After review and green main CI, create/open a dedicated issue
as repository owner (prefer lock conversation to collaborators) and set repository
variable `SHADOWOPS_STAGING_DISPATCH_ISSUE` to its issue number. No new secret, PAT,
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

## Protected invite verification

Second fixed command:

    /shadowops staging invite-verify <infra-sha-40hex> <identity-sha-40hex>

The dispatcher passes the fixed `VERIFY_STAGING_INVITATION` confirmation to
the existing protected staging workflow, without receiving its secrets.
The workflow independently checks the exact Infra checkout and bot dispatch
actor for correlated runs; the standalone manual invocation is retained.
It uses only the existing synthetic account, checks login, wrong/missing
invitation and duplicate registration with a valid invitation, then logs out.
No new account is intentionally created. The run is named
`Staging invite verify <comment-id>`; require both the original invite receipt
and `STAGING_DISPATCH_INVITE_VERIFIED` with that ID and both exact SHAs.
No operator may choose the workflow, environment, confirmation, account or code.

## Protected Pawn presence receipt

    /shadowops staging pawn-presence-verify <infra-sha-40hex> <identity-sha-40hex> <pawn-private-release-16hex>

The fixed child verifies the exact live Identity release and Pawn authenticated
document receipt, using the existing dedicated `portal_e2e` staging fixture
only. It checks guest/ordinary admin denial, cross-origin and invalid phase
denial, one admitted ephemeral heartbeat, the same exact document receipt and
revoked heartbeat denial after logout. No registration, save, role, deployment
or provider mutations; no secret values or account identifiers in logs. The
workflow rejects arbitrary endpoint/identity/phase and reads no account list.
It does not prove the admin's real role, frontend phase rendering or 90-second
expiry: these remain distinct authorized live/fixture tests. Match the exact
`STAGING_DISPATCH_PAWN_PRESENCE_VERIFIED` receipt to the owner comment.
