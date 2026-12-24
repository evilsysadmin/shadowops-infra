# GitHub governance inventory, 2026-12-24

Output of the read-only `discover` command. It is a dated observation, not live state, and
no rule was applied. "create" means that the managed ruleset does not exist yet.
Contract: [docs/github-governance.md](../github-governance.md)

| Repository | Mode | Action | Required checks | Existing protection kept |
| --- | --- | --- | --- | --- |
| ShadowOps-black-protocol | audit | create | — | — |
| Shadowops-spriteforge | audit | create | test | — |
| chess-studio | audit | create | Preflight · contracts, Security · Trivy + Docker, Tests · Backend, Tests · Frontend, Tests · Playwright | Protect main, classic protection |
| chronicles-of-matthias | audit | create | api-e2e, frontend-vitest-build-chromium, repository-contract | Protect main |
| cka-exam-simulator | audit | create | Live Kubernetes scenario smoke, frontend, go-scenario-contract, playable, scenario-core | — |
| football-of-matthias | audit | create | Football · required visual gate, XI · 60s live match and restart recovery | — |
| matthias-bridge-squad | audit | create | smoke | — |
| pawn-action | audit | create | Godot · gates, gameplay, 4 stages and Web export | — |
| shadowops-cyber-radar | audit | create | — | — |
| shadowops-infra | audit | create | compose | Protect main |
| snooker-of-matthias | audit | create | verify | — |
| star-adventures | audit | create | Core rules and episode tests, React build and browser smoke | protect main |
| tactical-shadowops | audit | create | compose-smoke, validate | Require status checks to pass |
| tactics-of-matthias | audit | create | Portable tactics profiles | — |

## Observed pull request checks

| Repository | Check | Seen in merged PRs | Safe to require |
| --- | --- | --- | --- |
| ShadowOps-black-protocol | export | 14/15 | no: intermittent, path_filtered |
| ShadowOps-black-protocol | smoke | 13/15 | no: intermittent, path_filtered |
| Shadowops-spriteforge | test | 6/6 | yes |
| chess-studio | Backend · Go | 15/15 | yes |
| chess-studio | Backend · Python | 15/15 | yes |
| chess-studio | Browser required · ${{ matrix.label }} | 14/15 | no: never_succeeded |
| chess-studio | Browser required · War Room · desktop board scale | 1/15 | no: not_observed |
| chess-studio | Browser · public production login | 1/15 | no: intermittent, never_succeeded, path_filtered |
| chess-studio | Build browser artifact once | 15/15 | yes |
| chess-studio | Contracts · PR track label | 15/15 | yes |
| chess-studio | Football · required visual gate | 15/15 | yes |
| chess-studio | Grafana dashboards · static contract | 2/15 | no: intermittent, path_filtered |
| chess-studio | Grafana live · query contract | 1/15 | no: intermittent, path_filtered |
| chess-studio | OCI host + backend signals reach Grafana | 1/15 | no: intermittent, never_succeeded, path_filtered |
| chess-studio | Preflight · contracts | 15/15 | yes |
| chess-studio | Production target smoke · unprivileged PR contracts | 1/15 | no: intermittent, path_filtered |
| chess-studio | Public route + authenticated gameplay | 1/15 | no: intermittent, never_succeeded, path_filtered |
| chess-studio | Publish dashboards | 2/15 | no: intermittent, never_succeeded, path_filtered |
| chess-studio | Security · Trivy + Docker | 15/15 | yes |
| chess-studio | Tests · Backend | 15/15 | yes |
| chess-studio | Tests · Frontend | 15/15 | yes |
| chess-studio | Tests · Playwright | 15/15 | yes |
| chess-studio | Tests · Playwright · ${{ matrix.lane }} | 12/15 | no: intermittent, never_succeeded |
| chess-studio | Tests · Playwright · learning-golden+learning-observation | 3/15 | no: intermittent |
| chess-studio | Tests · Playwright · regression-state+regression-school | 3/15 | no: intermittent |
| chess-studio | Tests · Playwright · smoke | 3/15 | no: intermittent |
| chess-studio | backend-arm64 | 1/15 | no: intermittent, path_filtered |
| chess-studio | baseline | 1/15 | no: intermittent, never_succeeded, path_filtered |
| chess-studio | candidate | 1/15 | no: intermittent, never_succeeded, path_filtered |
| chess-studio | classify | 1/15 | no: intermittent, path_filtered |
| chess-studio | staging-cors-contract | 1/15 | no: intermittent, path_filtered |
| chess-studio | terraform | 1/15 | no: intermittent, never_succeeded, path_filtered |
| chronicles-of-matthias | Publish SHA-pinned multi-arch image | 15/15 | no: never_succeeded |
| chronicles-of-matthias | api-e2e | 15/15 | yes |
| chronicles-of-matthias | frontend-vitest-build-chromium | 15/15 | yes |
| chronicles-of-matthias | public-webp-integrity-and-cors | 1/15 | no: not_observed, path_filtered |
| chronicles-of-matthias | repository-contract | 15/15 | yes |
| cka-exam-simulator | Fresh Identity lab boundary and immutable image | 7/15 | no: intermittent, path_filtered |
| cka-exam-simulator | Isolated account API and pinned runtime | 4/15 | no: intermittent, path_filtered |
| cka-exam-simulator | Live Kubernetes scenario smoke | 15/15 | yes |
| cka-exam-simulator | Pinned Identity Go JWKS + ephemeral JWT → CKA Python verifier | 3/15 | no: intermittent, path_filtered |
| cka-exam-simulator | frontend | 15/15 | yes |
| cka-exam-simulator | go-scenario-contract | 15/15 | yes |
| cka-exam-simulator | playable | 15/15 | yes |
| cka-exam-simulator | scenario-core | 15/15 | yes |
| football-of-matthias | Football · required visual gate | 15/15 | yes |
| football-of-matthias | Manager · deterministic career and save isolation | 15/15 | yes |
| football-of-matthias | Real Chromium · Godot Web boot | 15/15 | yes |
| football-of-matthias | XI · 60s live match and restart recovery | 15/15 | yes |
| football-of-matthias | recovery-review | 13/15 | no: intermittent, path_filtered |
| football-of-matthias | validate | 15/15 | yes |
| matthias-bridge-squad | package-private-candidate | 15/15 | no: never_succeeded |
| matthias-bridge-squad | smoke | 15/15 | yes |
| pawn-action | Godot · gates, gameplay, 4 stages and Web export | 15/15 | yes |
| shadowops-cyber-radar | validate | 15/15 | no: path_filtered |
| shadowops-infra | Admit exact green game source and prove signed-in sealed package locally | 2/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | Authenticated TLS runtime and least-privilege Mongo gate | 2/15 | no: not_observed, path_filtered |
| shadowops-infra | Check current exact source CI metadata without writes | 2/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | Isolated issuer core tests / Go vet / gofmt | 2/15 | no: not_observed, path_filtered |
| shadowops-infra | MongoDB ephemeral session CAS / revocation integration | 2/15 | no: not_observed, path_filtered |
| shadowops-infra | Offline release and security contracts (no secrets) | 2/15 | no: intermittent, path_filtered |
| shadowops-infra | Pawn Action · Cloudflare read-only inventory | 1/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | Pawn Action · offline hostname/ownership contracts | 1/15 | no: intermittent, path_filtered |
| shadowops-infra | Private R2 first publication · bind and deploy once | 2/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | Private R2 first publication · offline contracts | 2/15 | no: intermittent, path_filtered |
| shadowops-infra | Private R2 release · admitted export into the private bucket | 2/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | Private R2 release · offline contracts | 2/15 | no: intermittent, path_filtered |
| shadowops-infra | Private R2 update · create-only runtime and deploy once | 2/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | Private R2 update · offline contracts | 2/15 | no: intermittent, path_filtered |
| shadowops-infra | Produce private SHA-pinned Pages candidate (NEVER deploy) | 2/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | Promote verified staging bytes to the DNS apex | 3/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | Protected Pages deploy (requires production environment approval and healthy IdP) | 2/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | Provision StarAdvs audience and activate the pinned Atlas Identity | 4/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | Publish SHA-pinned Identity staging image | 2/15 | no: not_observed, path_filtered |
| shadowops-infra | Replica-set atomic suspension and session revocation | 2/15 | no: not_observed, path_filtered |
| shadowops-infra | Request one fresh Tactical release after Infra contention | 2/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | Root ownership and promotion integrity contracts | 3/15 | no: intermittent, path_filtered |
| shadowops-infra | Staging Worker, packaging and Cloudflare allowlist contracts (no secrets) | 2/15 | no: intermittent, path_filtered |
| shadowops-infra | Verify source provenance and reject corrupted artifacts | 2/15 | no: intermittent, path_filtered |
| shadowops-infra | Visual QA / 3D and fallback screenshots | 4/15 | no: intermittent, path_filtered |
| shadowops-infra | activate | 2/15 | no: intermittent, never_succeeded, ambiguous_producer |
| shadowops-infra | admit | 4/15 | no: intermittent, never_succeeded, ambiguous_producer |
| shadowops-infra | atlas-backup | 4/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | atlas-canary | 4/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | atlas-custody | 4/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | atlas-preflight | 4/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | atlas-prepare | 4/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | atlas-release | 4/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | atlas-restore-rehearsal | 4/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | atlas-roles | 4/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | atlas-roles-check | 4/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | atlas-rotate-inventory | 4/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | atlas-snooker-config | 4/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | atlas-staradvs-release | 4/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | backup | 4/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | compose | 15/15 | yes |
| shadowops-infra | contracts | 15/15 | no: ambiguous_producer |
| shadowops-infra | deploy | 4/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | identity | 1/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | inspect | 6/15 | no: intermittent, never_succeeded, ambiguous_producer |
| shadowops-infra | observe | 1/15 | no: intermittent, never_succeeded, ambiguous_producer |
| shadowops-infra | pawn-action-custody | 4/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | plan-contract | 2/15 | no: intermittent, path_filtered |
| shadowops-infra | portal | 4/15 | no: intermittent, path_filtered |
| shadowops-infra | provision | 4/15 | no: intermittent, never_succeeded, ambiguous_producer |
| shadowops-infra | publish | 3/15 | no: intermittent, never_succeeded, ambiguous_producer |
| shadowops-infra | registered-domain | 2/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | registered-holding-shell | 2/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | registered-package | 2/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | registered-pages-apply | 2/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | registered-pages-plan | 2/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | registered-pages-reconcile-empty | 2/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | registered-staging-inspect | 2/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | upgrade | 2/15 | no: intermittent, never_succeeded, path_filtered |
| shadowops-infra | verify | 7/15 | no: intermittent, never_succeeded, ambiguous_producer |
| snooker-of-matthias | verify | 15/15 | yes |
| star-adventures | Audit locked frontend dependencies (including dev) | 2/15 | no: intermittent, path_filtered |
| star-adventures | Core rules and episode tests | 15/15 | yes |
| star-adventures | Genuine touch 390/430 solo + formation and desktop mouse rollback | 3/15 | no: intermittent, path_filtered |
| star-adventures | React build and browser smoke | 15/15 | yes |
| star-adventures | Remaining Chrome journeys (shard 2/5) | 15/15 | yes |
| star-adventures | Remaining Chrome journeys (shard 3/5) | 15/15 | yes |
| star-adventures | Remaining Chrome journeys (shard 4/5) | 15/15 | yes |
| star-adventures | Remaining Chrome journeys (shard 5/5) | 15/15 | yes |
| star-adventures | Three original GLBs + real K-47 full-sector Chrome A/B | 5/15 | no: intermittent, path_filtered |
| tactical-shadowops | browser (field) | 10/15 | yes |
| tactical-shadowops | browser (scenarios) | 10/15 | yes |
| tactical-shadowops | browser (stock) | 10/15 | yes |
| tactical-shadowops | compose-smoke | 15/15 | yes |
| tactical-shadowops | prepare | 10/15 | yes |
| tactical-shadowops | validate | 15/15 | yes |
| tactics-of-matthias | Portable tactics profiles | 15/15 | yes |
| tactics-of-matthias | Tactics Go API contracts | 6/15 | no: intermittent, path_filtered |
