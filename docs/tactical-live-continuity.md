# Tactical authenticated release continuity

The protected [continuity workflow](../.github/workflows/tactical-live-continuity.yml)
runs the Infra-owned browser observer against staging, not a local mock.
It does not publish, dispatch other workflows, or receive provider credentials.

## One-time setup

Create an ordinary, dedicated staging account with username matching
`tacticalcanary_[a-z0-9_]{3,16}`. Do not reuse a personal or admin account.
Verify its immutable Identity subject through the approved operator path.
Create a dedicated GitHub environment `tactical-continuity`, restricted to
the main branch, with only these environment secrets:

- TACTICAL_CANARY_USERNAME
- TACTICAL_CANARY_PASSWORD
- TACTICAL_CANARY_SUBJECT (the UUID of the dedicated account)

Set repository variable TACTICAL_CANARY_ENABLED=true only after the account
and environment are reviewed. Optionally set TACTICAL_CANARY_SCHEDULE_ENABLED=true
to enable the daily 06:04 UTC observation. Do not copy Cloudflare, OCI, source
repository read tokens, or administrative credentials into this environment.
No account provisioning or credential creation is performed by this workflow.

## Run

Dispatch `tactical-live-continuity.yml` on main. The browser signs in,
checks the subject, deploys a disposable mission, and emits a baseline SHA.
Run a normal protected reconciliation while the observer is active, or
allow the existing 15-minute reconciliation schedule to run. The observer
has a 15-minute observation window; scheduled jobs can be delayed and there
is no baseline-before-publish synchronization guarantee.

A pass requires the SHA to change, the same browser document and subject to
remain healthy at all sampled points, and at least 90 seconds of post-change
observation with successful token renewal and session exchange. A missing
release is explicitly inconclusive (nonzero exit), not a green acceptance.
Correlate the SHA and timestamps with the publisher's
TACTICAL_STAGING_PUBLISHED_SHA_VERIFIED receipt. Status and fixed diagnostic
stage names may be logged; credentials, cookies, tokens, response bodies,
screenshots and browser state are never intentionally recorded.

The browser checks sample continuity rather than proving absence of all
transient failures. The mission uses disposable synthetic progress. The
workflow is disabled by default; PR jobs execute only offline contracts.
