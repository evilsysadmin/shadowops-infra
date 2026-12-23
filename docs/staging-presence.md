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
No public endpoint or runtime activation is added by this contract.

## Integration sequence (staging only)

1. Pawn Action browser pilot emits only a fixed phase (lobby, playing,
   results) every 30s while visible and active. Failed telemetry never pauses
   gameplay, renews a session or ejects the player.
2. Same-origin protected Worker route derives exact authenticated subject
   and existing game audience; no client subject, game selector or timestamp.
   The server-to-server Identity ingress reuses the already provisioned
   application consumer credential and exact live JTI/session/account check.
   Dedicated bounded limits must not starve login or freshness traffic.
3. Private aggregate-only scrape through existing monitoring trust boundary.
   Gauge names: shadowops_active_users globally, shadowops_game_active_users
   by game, shadowops_game_active_players by game/phase. No account or per-mission
   label. Expose scrape health to distinguish no players from no data.
   Grafana on the existing miniPC shows concurrent users and game/phase counts.
   First prove the private export path before opening any listener.
4. Verify duplicates, multiple games, expired sessions, hidden tabs, stale
   observations, cardinality and unavailable telemetry in synthetic staging.
   Require actual pilot proof before rollout. Individual progress, if later
   needed, belongs in a separate admin-authorized minimal-retention view,
   never Prometheus labels.

This contract does not alter production, move DNS, provision credentials or
migrate game deployment workflows. Tactical phase vocabulary is reserved for
future expansion; it does not claim Tactical integration.
