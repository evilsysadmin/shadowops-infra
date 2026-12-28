# ShadowOps staging credential consolidation (audit / proposed contract)

**Status: inventory, not migration approval.** No secret values, provider permission
claims, credential changes, publication or production changes are made by this
slice. The staging migration remains gated on demonstrated recovery,
concurrency, compatible operator installation and authenticated rollback.

## Owner decision, 2026-12-28: one Cloudflare writer

The owner decided to use one Cloudflare token for every ShadowOps project
instead of one per project and role. This replaces the writer rows of the role
table below; the rest of the document stays as background.

- **Writer:** `CLOUDFLARE_API_TOKEN`, in the repository secrets and in the
  `staging` environment of Infra. Grants: Pages Edit, Workers R2 Storage Edit,
  Workers Scripts Edit, Cloudflare Tunnel Edit, Account Settings Read, and DNS
  Edit and Zone Read on the ShadowOps zone.
- **Reader:** `CLOUDFLARE_INVENTORY_READ_TOKEN` stays separate. Operations that
  compare a reader with a writer still refuse the same value for both.
- **Access policies:** `CLOUDFLARE_ACCESS_WRITE_TOKEN` stays separate.
- **Accepted cost:** the writer is shared by staging and production jobs and
  reaches every project of the account, so a leak or a revocation affects all
  of them. Scripts keep their exact project, bucket and confirmation checks.

Expand (this change): workflows take the writer from `CLOUDFLARE_API_TOKEN`
and keep the variable names the scripts read. The old secrets stay in place
and unused, so reverting this change restores the previous mapping:
`FOOTBALL_R2_API_TOKEN`, `PAWN_ACTION_PAGES_PROVISION_TOKEN`,
`PAWN_ACTION_PAGES_DEPLOY_TOKEN`, `SHADOWOPS_STAGING_ONBOARDING_TOKEN`,
`SHADOWOPS_SHADOWOPS_BLACK_PROTOCOL_PAGES_PROVISION_TOKEN` and
`SHADOWOPS_SHADOWOPS_BLACK_PROTOCOL_PAGES_DEPLOY_TOKEN`.

The onboarding operator still uses two of those names to label a role and to
check that the secret exists; that goes with the contract step.

Contract (later, with the owner's approval): move the operator to the shared
name, delete those secrets and revoke their tokens once Football, Pawn Action and Black Protocol have each published
with the shared writer and one rollback has been proven.

The separate reviewed Tactics first-publication adapter uses the same shared
writer for exact bucket inventory/create, private release upload and first
Pages binding/publication. No additional R2 secret is required. Its owner
admission, exact source and holding/DNS evidence, separate inventory reader
and canonical guest denial remain mandatory. No change to Chess, whose cache
rules need grants this token does not have.

## Reproduce the inventory

From local checkouts of the repositories under review (all required Git objects
must already be present):

```sh
python3 -m pip install 'PyYAML==6.0.2'
python3 -B scripts/workflow_secret_inventory.py . ../pawn-action ../tactics-of-matthias
```

The report reads only committed Git HEAD workflow YAML and local action
manifests, reports commit, file, job, declared environment, static secret
references, reusable-workflow declarations, nonliteral lookup and inheritance
markers. It does not read local secret files, workflow logs, environment
secret metadata, token values, actual provider grants or cloud resources. A
name in the report is a *potential consumer*, not proof that the secret exists
or that two same-name secrets have the same value or scope. The built-in
`GITHUB_TOKEN` is not another credential to create. Dynamic environment names,
`secrets: inherit`, and dynamic lookups require explicit review; do not infer that
all inherited credentials are used or that a static scan covers every shell,
external action, delegated workflow or Vault consumer. Do not upload a raw
cross-repository report as a public artifact (a future private repository name
may itself be confidential).

### Baseline observed 2026-12-27

Committed snapshots, workflow + local action manifests, distinct referenced or
declared names including identifiers and built-ins. Counts are not numbers of
actual issued tokens or secrets.

| Repository | HEAD (short) | Files | Names | Delivery credential pattern |
|---|---|---:|---:|---|
| shadowops-infra | aa86e5b | 166 | 51 | legacy + common, dynamic lookup in onboarding |
| chess-studio | 7495bcc | 79 | 21 | legacy Cloudflare/OCI and other app/CI roles; one inherit call |
| chronicles-of-matthias | ff8b47e | 8 | 3 | Infra signal, synthetic invite, built-in token |
| star-adventures | b15780d | 6 | 1 | Infra signal |
| tactical-shadowops | 9a39221 | 6 | 1 | Infra signal |
| football-of-matthias | 8e15819 | 7 | 1 | Infra signal |
| snooker-of-matthias | 110faf5 | 2 | 1 | Infra signal |
| matthias-bridge-squad | 0bdeb84 | 2 | 1 | Infra signal |
| pawn-action | 3253341 | 2 | 1 | Infra signal |
| ShadowOps-black-protocol | f2591ca | 3 | 1 | Infra signal |
| tactics-of-matthias | c8b826d | 2 | 1 | built-in token only; first protected publication pending |

Seven games already use only `SHADOWOPS_INFRA_ACTIONS_TOKEN` in their workflows.
Keep the game CI/source signal separate from provider credentials. It is not a
Cloudflare writer; same-name secrets in different repositories still require
provider-side metadata/installation review. Prefer short-lived GitHub App
installation tokens where the existing reviewed source-read/dispatch capability
supports them; do not combine read-only and actions-write App privileges.

## Credential roles instead of project names (original audit proposal)

The table below records the pre-expand proposal; the explicit owner decision
and current implemented mapping above supersede the proposed writer split.

These are target *roles*, not instructions to mint one new token per row. First
reuse a suitable existing credential under a common staging-only alias only if
its provider/account/scope and lifecycle are verified. Temporary name overlap
is intentional during expand/contract; no broad fallback, automatic token
selection, or cross-environment aliasing.

| Role | Current relevant names in Infra | Target / boundary |
|---|---|---|
| Cloudflare inventory read | `CLOUDFLARE_INVENTORY_READ_TOKEN` | Keep dedicated read-only. Can report owned project/bucket state; never substitute a writer. Access policy read is a separate capability (`CLOUDFLARE_ACCESS_READ_TOKEN`). |
| Locked domain onboarding | `SHADOWOPS_STAGING_ONBOARDING_TOKEN` | Existing common staging Pages/DNS onboarding credential. Rare explicit operations on reviewed target only; no routine release secret exposure. |
| Private bucket bootstrap + first binding | `SHADOWOPS_STAGING_R2_PROVISION_TOKEN` (Tactics), `PAWN_ACTION_PAGES_PROVISION_TOKEN`, `SHADOWOPS_SHADOWOPS_BLACK_PROTOCOL_PAGES_PROVISION_TOKEN` | Existing common name for future exact R2 staging onboards. First release also needs authorized binding creation. Before consolidation, verify provider grant, no production authority added, exact allowed project/bucket and privacy gates. |
| Routine release publication | `PAWN_ACTION_PAGES_DEPLOY_TOKEN`, `SHADOWOPS_SHADOWOPS_BLACK_PROTOCOL_PAGES_DEPLOY_TOKEN`, historical `CLOUDFLARE_API_TOKEN` | Proposed common staging-only publish capability (Pages deployment, not DNS/bootstrap). Verify account-wide effects, isolated environment policy, and whether current deployment provider can narrow privileges. Do **not** make a generic `CLOUDFLARE_API_TOKEN` fallback: the same name is also referenced by production workflows. |
| Private release data plane | Current Pawn/Black publisher derives S3 credentials from provisioning token; other asset paths use access-key pairs | Separate bucket-scoped routine immutable object upload/readback from account-wide bucket administration where provider permits. Prefer a single credential restricted to the explicitly reviewed staging release buckets, with separate read-only and put rights when practical. Keep existing artwork/media credentials isolated from protected runtime bundles and production. |
| GitHub source read and delivery signal | `TACTICAL_SOURCE_READ_TOKEN`, `SHADOWOPS_SOURCE_READ_APP_PRIVATE_KEY`, game `SHADOWOPS_INFRA_ACTIONS_TOKEN` (callee `INFRA_ACTIONS_TOKEN`) | Existing short-lived source-reader App rollout, one exact source signal contract. Separate source-read from dispatcher authorization and Actions write. Never expose a provider writer in game CI. |
| Identity, OCI, Vault, database, E2E accounts | Existing environment-scoped credentials | Not interchangeable with deployment tokens. Keep existing boundaries, including production and test identities; do not rotate or coalesce them as part of this proposal. |

The same common provisioning token is not automatically suitable for a routine
publisher. Current private R2 upload uses the token ID/value-derived S3 keys
([onboarding contract](project-onboarding.md)); replacing the underlying token
changes the credentials used for object access. Prove create-only PUT/readback,
existing prior object access, canonical protected delivery and rollback before
retiring any old token. Neither the name `PAWN_ACTION_PAGES_PROVISION_TOKEN` nor
a green dry run proves that its Cloudflare grant is appropriate for Tactics.
Do not ask for raw token values in chat, copy them into Git, or log them. A
provider-side metadata-only receipt or owner-reviewed scope check is necessary.

### Actual first targets

- Pawn: `pawn-action-domain-reconcile.yml`, `pawn-action-pages-create.yml`,
  `pawn-action-locked-pages-deploy.yml`, `pawn-action-private-r2-create.yml`,
  `pawn-action-private-release.yml` reference the old provisioner. The locked
  Pages and private release workflows reference its deploy token. These have
  live release and rollback dependencies; do not retire them yet.
- Black Protocol: `project-onboarding.yml`, `project-private-r2-bucket.yml`,
  `project-private-r2-release.yml`, `project-private-r2-first-publish.yml`,
  `project-private-r2-update.yml` reference its legacy provisioner; first,
  update and onboarding workflows also reference its deploy token. Routine
  update still receives the provisioner; separate that data-plane path first.
- Tactics: the shared writer is wired into the exact bucket/release paths
  and reviewed first protected frontend workflow; owner-dispatch admission
  remains required. Do not advance the exact first candidate or admit any
  additional project through a generic fallback.
- General Cloudflare legacy token: referenced in staging, production, dynamic
  and jobs without a declared environment. Analyze per job and environment
  binding before replacement; a name alone is not provenance.
- `project-onboarding.yml` has nonliteral secret lookups from a target output.
  Replace only through a reviewed finite credential-role map and existing
  descriptor checks; fail closed on unknown roles. Chess's inherited secrets
  need separate explicit reusable-workflow mapping review.

## Expand and contract: deploy protocol

1. **Expand (offline):** derive the credential consumer map from immutable
   checkout SHA, then validate secret *presence* from owner-authorized GitHub
   environment metadata without values. Confirm provider grant and account
   scope independently. Record role, consumer, environment and rollback plan;
   map the target through a closed reviewed role enum, not names derived from
   arbitrary inputs. Do not grant new broad permissions merely to shorten the
   list of names. The proposal above does not authorize creation or revocation.
2. **Admit source:** keep small per-game CI signal, exact main SHA and approved
   artifact/hash, source token separate. Central Infra owns serialized queue
   and stale-event policy; do not cancel an admitted deployment because another
   Infra revision arrives. See [delivery queue](game-deployment-queue.md).
3. **Provision on demand:** rare owner-admitted DNS, locked holding, bucket
   creation and Identity binding in separate narrow operations; inventory
   before/after, reject unsafe existing state, resume unknown writes only
   after observation. Production is excluded. No generic SSH/root access.
4. **Publish:** normal updates consume only role-specific runtime credentials;
   exact immutable object set, verify bytes and previous canonical release,
   fresh Infra guard, publish once, independent guest denial and exact SHA
   receipt. Preserve existing source and provider protections, app bindings,
   secrets, rollback pointers and previous releases.
5. **Verify pilot:** actual staging release and rollback on a real authenticated
   disposable session, game-state continuity and fail-closed guest check;
   demonstrate retry recovery and concurrent queued delivery. If any proof
   fails, stop and retain the prior mapping; green CI alone is insufficient.
6. **Contract:** after two verified real releases plus one verified rollback,
   inventory all consumers again, including host/Vault and callable workflows.
   Remove an old YAML alias only after no consumers remain and operator can
   roll back. Remove GitHub secret metadata or revoke provider credentials only
   with an explicit approved plan, no production impact, and proven replacement.
   The next project is a separate review, never a fleet-wide token swap.

First prove this with the existing pending Tactics first publication only when
its credentials and existing gating are verified. Separately stabilize the
Chronicles host-reader automation. No expansion of existing-game migration
while the staging standard's remaining NO-GO evidence is unresolved.
