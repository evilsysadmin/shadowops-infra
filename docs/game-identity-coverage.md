# ShadowOps ID · cross-game guest exposure inventory

This is a **read-only detection control**, not a rollout or proof of working
ShadowOps ID. No Cloudflare/OCI/Identity credentials are used. Run
`python3 -m unittest discover -s tests -p test_game_identity_exposure.py -v`
and `python3 scripts/game_identity_exposure.py audit` from Infra.

The registry in `scripts/game_identity_exposure.py` covers the ten separate
game repositories, including Black Protocol and Tactics of Matthias. The latter
is also probed while its standalone origin is in holding; once published, move
it from `HOLDING` into `GAMES`. The universe staging portal and the CKA/CyberRadar
auxiliary login surfaces are also inventoried. This credential-free audit checks
canonical custom hosts only. Pages project names are not assigned hostnames:
a provider may append a suffix, and an unsuffixed hostname could belong to an
unrelated account. The separate read-only provider inventory resolves and tests
actual main and historical aliases, including holding projects.

**Strict guest contract:** canonical game root and `/index.html` must not
silently serve anonymous application content. Both GET and HEAD are checked.
Actual Pages aliases must not serve the game either, as checked by the separate
[provider inventory](game-identity-pages-history.md). HTTP 200/206 raises
`REVIEW_ANONYMOUS_200`, even if the response might be an intentionally public
login shell. An anonymous web shell alone does not establish a private API leak.
The report separates frontend/asset observations from actual private API
status; a 200 on either remains a review signal. The read-only Identity account
list uses a fixed unauthenticated POST with a limit of one, never an account
management or deletion operation. No response bodies are read or printed.

Redirects, network failure, canonical 404 and 503 do not demonstrate working
login. No credentials, cookies, redirect following or TLS bypass are used;
concurrency is bounded. An outage remains explicitly unverified.

The nightly/manual **Games · ShadowOps ID guest exposure audit** runs only on
trusted Infra main. PRs run offline contract tests, not network probes. An
audit failure is a triage signal, not permission to weaken the Identity gate.

Before saying **every game is protected**, verify current Cloudflare DNS,
Pages and immutable aliases, guest HTML/JS/API denials, each exact issuer and
audience, real account login, logout/revocation, cross-account isolation and
SHA-pinned live browser acceptance. This inventory deliberately claims none
of those user-session checks.
