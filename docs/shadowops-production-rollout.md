# ShadowOps production rollout — evidence and gates

Status: inventory and plan only. No production mutation or publication authorized by this document.

## Public inventory — 2026-12-24, 08:45 UTC

Infra reviewed revision: `be5ddcebf08f880aa2b4115442027e7503556449`. Unauthenticated HTTPS GETs to the canonical existing host or **candidate** production name (no cookies, credentials or redirects); Cloudflare DNS-over-HTTPS A/AAAA/CNAME checks. An HTTP shell is not authenticated gameplay; a DNS answer is not provider ownership. Empty DNS answers on candidate names may be empty non-terminals because staging hostnames exist below them. A proxy 503 without DNS is not evidence that an origin is deployed or unhealthy.

| Catalog entry | Production host or candidate | DNS / unauthenticated observation | Release state |
|---|---|---|---|
| Universe portal | shadowops.dpdns.org | A records; root 200, release.json 200 (environment production) | Legacy public portal; not protected |
| ShadowOps ID | id.shadowops.dpdns.org | NXDOMAIN (A/AAAA/CNAME); HTTP probe 503 | Not publicly ready |
| Chess Studio | chess-studio.shadowops.dpdns.org | A records; root and release.json 200 | Existing frontend; real login and gameplay not tested |
| Chronicles of Matthias | chronicles.shadowops.dpdns.org | A records; root and release.json 200 | Existing frontend; retain release train and legacy access |
| Matthias Bridge Squad | bridgesquad.shadowops.dpdns.org | A records; root and release.json 401 | Existing deny-guest shell; authenticated play unverified |
| Star Adventures | staradvs.shadowops.dpdns.org | no A/AAAA/CNAME answer; HTTP probe 503 | Candidate name only |
| Tactical ShadowOps | tactical.shadowops.dpdns.org | no A/AAAA/CNAME answer; HTTP probe 503 | Candidate name only |
| Football of Matthias | football.shadowops.dpdns.org | no A/AAAA/CNAME answer; HTTP probe 503 | Candidate name only |
| Pawn Action | pawnaction.shadowops.dpdns.org | no A/AAAA/CNAME answer; HTTP probe 503 | Candidate name only |
| Billiards of Matthias | snooker.shadowops.dpdns.org | no A/AAAA/CNAME answer; HTTP probe 503 | Candidate name only |
| Tactics of Matthias | tactics.shadowops.dpdns.org | no A/AAAA/CNAME answer; HTTP probe 503 | Candidate name only; standalone runtime not yet playable even in staging |
| ShadowOps: Black Protocol | blackprotocol.shadowops.dpdns.org | no A/AAAA/CNAME answer; HTTP probe 503 | Candidate name only |

Neither provider ownership nor historical aliases have been inventoried. No account data was queried. Existing public frontend shells do not imply public access to protected game or save APIs.

Independent corroboration: [Bridge production Identity public readiness, run 51375628872](https://github.com/evilsysadmin/shadowops-infra/actions/runs/51375628872) emitted `service=unavailable jwks=unavailable login=unavailable public_surface=not-ready`; its successful workflow is an observation, **not** a ready IdP. [Chronicles production audit 51372702289](https://github.com/evilsysadmin/shadowops-infra/actions/runs/51372702289) external readiness and signed release job passed, but the scheduled train-trigger check failed; keep that separate from this rollout.

## Prioritized blockers

1. **P0: independent production Identity.** The current [platform contract](../config/identity/platform-contract.json) documents isolated environments, and only four production audiences (including CKA preview and Bridge). Universe portal is not registered. Existing production [operator chain](identity-production-makefile.md) is not proof of running infrastructure. Establish host capacity/isolation and current non-sensitive readiness first. Reuse reviewed Mongo TLS/replica, encrypted backup and restore, image-by-digest, loopback origin, dedicated production tunnel and native account operators. No reuse of staging DB, keys, cookies, accounts, credentials or invitation code. Keep staging and legacy production services intact. No DNS attachment before live origin proof.
2. **P0: protect the landing.** Existing [root release](portal-root.md) promotes an older **public** static catalog. Do not execute it unchanged for the protected root. Separate production audience/issuer and a protected-to-protected or carefully reversible initial cutover. Reuse tested staging UI and art, not staging URLs or credentials. Verify provider ownership, prior canonical bytes/deployment, aliases, redirect/cookie isolation, anonymous denial of HTML/assets/manifest and real authenticated navigation/log out before switching. Do not create a public candidate or use DNS as an auth gate.
3. **P1: games, one by one.** Existing Chess/Chronicles remain on their current live paths until app-specific same-environment parity and save continuity are proved. Bridge is a first production-native pilot because its DNS and fail-closed shell already exist; do not unlock without prod Identity service proof, exact release, real login/logout/renewal/revocation and alias closure. No broad write authority. After Bridge, select one lightweight staging-proven game and validate real production rollback then extend only one reviewed adapter at a time. Godot games require separate private R2 delivery, not public Pages files. Backends and persistence are independent per app; require resource/dependency and backup inventory. No link in the production catalog until that game's exact production receipt and authenticated play have been checked. Tactics remains in development.
4. **P1: operator toil.** Generalize existing proven fixed-operation dispatcher patterns only after reviewing production authorization and credential custody. Production protected environments, exact SHAs, signed artifacts, strict allowed operations, dedicated serialization and dry-run by default; no arbitrary shell, cross-environment secrets or workflow dispatch based on untrusted issue authors. No automatic production promotion or bypass of reviewers. Preserve current trains. Reconcile ambiguous provider writes by readback, not repeat.

## Release checklist

- Read-only ownership, capacity and dependency inventory (A1 resource headroom, storage, network isolation and backups); report blocked unknowns without revealing credentials.
- Reviewed production Identity bootstrap/restore test; independent signed image proof, exact TLS/JWKS, production-only audience/issuer and cross-environment denial; native synthetic account lifecycle and confirmed revocation.
- Dedicated production DNS/Cloudflare private origin inventory; exact current/previous deployment and safe rollback evidence; explicit scoped production change review.
- Protected landing code and CI; offline mocked publication/rollback/guest/ordinary user tests. Only live authenticated browser receipt proves a player-facing rollout.
- For each catalog entry: exact source and artifact, required CI, isolated persistence, canonical host and audience, guest/alias denial, login/play/save/logout and rollback, then catalog link. Preserve existing DNS/traffic unless explicitly approved for that cutover. Track staging rollback audit separately; no expansion of staging migrations while that audit is blocked.

The next reversible engineering increment is a consolidated read-only production host/Identity readiness report using the existing least-privilege operator contracts (not another secret or generic command runner), followed by an offline protected production catalog/landing candidate only when the production Identity admission path is reviewed.
