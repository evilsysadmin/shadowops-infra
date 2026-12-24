# ShadowOps staging presence contract

A login or token renewal does not mean someone is playing. Count unique
authenticated account/game pairs after an admitted heartbeat from a visible,
active game screen. Send every 30s; expire after 90s without a heartbeat.
Multiple tabs are one user per game. Global concurrency counts an account
once even across two games; per game counts its latest admitted phase.
These are near-real-time gauges, not authoritative game state.

The pure Go tracker keeps only ephemeral process-keyed HMAC identifiers in
memory, no database changes, no IP, username, tokens, saves, device ID or
free-text labels. Maximum 1024 active account/game pairs; additional pairs
are refused rather than evicting valid users. Expired entries are removed
on heartbeat and scrape (private scrapes must continue when idle). Restart
resets presence; telemetry recovers within the next heartbeat interval.
The staged service adds a POST-only ingress with the existing Pawn Action service credential and a live, audience-bound freshness check. It returns 204, never any telemetry or user data. No browser CORS, cookies, client timestamps, or free-text labels is admitted. No game sends heartbeats until the publisher adaptation is reviewed and deployed.

## Integration sequence (staging only)

1. Pawn Action browser pilot emits only a fixed phase (lobby, playing,
   results) every 30s while visible and active. Failed telemetry never pauses
   gameplay, renews a session or ejects the player.
2. Same-origin protected Worker route derives exact authenticated subject
   and existing game audience; no client subject, game selector or timestamp.
   The server-to-server Identity ingress reuses the already provisioned
   application consumer credential and exact live JTI/session/account check.
   Dedicated bounded limits must not starve login or freshness traffic.
3. First delivery surface: the existing Identity staging /admin page
   (Observatorio ShadowOps). The inventory API already checks a live native
   admin session and audits each read in a majority transaction, using the
   separately provisioned inventory principal. Extend its successful response
   with global observed presence, per-game phases, exact native registration
   count, last-seven-days registrations and the existing per-account createdAt.
   A bounded join with the already-authorized account page gives current
   game/phase by account, without persisting identifiers or exposing them via
   metrics. Non-eligible or sessionless accounts are not joined. No new
   admin secret or username-based role bypass: use the existing audited role
   operator for the verified owner account. Do not silently grant roles.
   The HTML shell itself contains no private data; guest/user API reads stay
   denied. Hide private data after logout or a failed read; no false zero
   prior to the first admitted observation since service restart.
4. Optional later private aggregate-only scrape through existing monitoring trust boundary.
   Gauge names: shadowops_active_users globally, shadowops_game_active_users
   by game, shadowops_game_active_players by game/phase. No account or per-mission
   label. Expose scrape health to distinguish no players from no data.
   Grafana on the existing miniPC shows concurrent users and game/phase counts.
   First prove the private export path before opening any listener.
5. Verify duplicates, multiple games, expired sessions, hidden tabs, stale
   observations, cardinality and unavailable telemetry in synthetic staging.
   Require actual pilot proof before rollout. Individual phases appear only in the existing authorized account roster, never Prometheus labels. Presence expires after 90s, even if a game session ends earlier; this is observed activity, not authorization or authoritative save state.

This contract does not alter production, move DNS, provision credentials or
migrate game deployment workflows. Tactical phase vocabulary is reserved for
future expansion; it does not claim Tactical integration.

The fixed protected Pawn presence verifier also observes a fresh Chromium
navigation through the real central callback. The browser does not inject
Godot events, send a heartbeat itself, start a mission or restore a save.
The receipt requires the exact private release in the document header and
navigation timing, a visible ready canvas, and the actual lobby heartbeat
HTTP 204. It closes the page and revokes only the dedicated synthetic
session. No screenshots, traces, account list or credential values are
retained. A separate transport receipt still checks revoked/invalid access;
admin roster rendering and 90-second expiry require a separately authorized
admin session, not a promoted test account.
