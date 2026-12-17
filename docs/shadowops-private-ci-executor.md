# ShadowOps private executor — phase 2

The bootstrap in #977 supplies the disposable guest runner. This phase adds the
operator-side admission plan and a private executor canary template; it does not
dispatch source builds or create a repository. The public Infra repository must
never run this template against the home runner.

## One-time private repository setup

From a trusted workstation authenticated as evilsysadmin, explicitly create
the proposed private repository (if it does not already exist):

~~~sh
gh auth switch --hostname github.com --user evilsysadmin
gh repo create evilsysadmin/shadowops-ci --private --add-readme
python3 host/private-ci-admission.py evilsysadmin/shadowops-ci
~~~

Do not recreate an existing repository, change visibility, or copy a private
credential into the guest. The connector used to prepare this PR does not
provide repository creation. Configure the private repository to limit write
and workflow dispatch access; only reviewed main workflows are allowed.
Copy the reviewed ops/private-ci/templates/canary.yml to
.github/workflows/canary.yml in that private repository and commit via the
operator's reviewed process. The template is intentionally outside Infra's
.github/workflows.

After guest isolation, registration and Idle status have been verified, run
the private canary manually from main. It uses no checkout, no repository
permissions and no secrets, verifies basic VM/Docker availability and runs a
pinned disposable container. Verify removal of the ephemeral registration
and destroy/revert the guest. Do not retain job filesystem or credentials.
This test cannot prove the hypervisor firewall is correct.

## Read-only source planning

The first recipe identifiers are chess-frontend-v1, tactical-frontend-v1 and
football-frontend-v1. Their proposed test scope is the existing npm frontend
test/build scripts; the Chess recipe template is implemented below, while Tactical and Football remain plan-only. Run the
planner with the exact source SHA reviewed by the operator:

~~~sh
python3 host/private-ci-source-plan.py evilsysadmin/chess-studio "$REVIEWED_SHA"
~~~

The planner requires the intended account, a private executor, admitted public
source metadata, admin permission, protected main and the exact current main
SHA. It accepts no commands, workflow paths, alternate URLs or refs. It
does not fetch source files or launch a job. Protection is a coarse API signal,
not proof of review provenance or branch rules; the operator must separately
review the commit and policies. Revalidate at future dispatch time; reject
stale plans, never trust plan JSON as signed authorization.

At initial inspection Chess Studio reported main protected; Tactical and
Football did not. No branch protection changes were made. Future source
execution needs immutable recipes, isolated per-job guests and dependency
controls. Public repository CI remains hosted by default; do not replace
required checks or duplicate costly builds automatically. A central runner
does not inherently save money on public repositories already eligible for
free standard hosted execution.

Next: actual private canary, admission receipt and guest lifecycle, then one
reviewed post-merge source test. No production deployment credentials, no
arbitrary pull request code and no source-check publication until independently
verified evidence is implemented.

## First source execution recipe (phase 3)

`ops/private-ci/templates/chess-frontend.yml` is a manual workflow for the private executor only. Install after a successful isolated canary, using a fresh guest with trusted system Node 22 and npm installed (the original bootstrap does not install Node). Do not register a runner on the public source repo. The workflow takes only a full reviewed SHA, rechecks public repository metadata and current protected main without credentials, clones only that fixed public repository's main, verifies the fetched HEAD before any npm command, then runs the existing lockfile-based `npm ci`, `npm run test:all` and `npm run build` in frontend. A main advance during admission/fetch fails closed. It has no checkout of executor source, no explicit token, no production secrets, no deployment, no status publication and no artifact upload. The operator must independently review SHA and branch rules; `protected: true` alone is not proof of a mandatory review. npm and source scripts are executable code, so destroy the isolated guest after one job and do not assume guest Docker or a workflow label is a security boundary. A successful run is supplemental frontend evidence only, not full Chess CI. The template shares the same executor concurrency group as the canary, but cross-repository capacity orchestration remains unimplemented. Tests exercise embedded admission logic and shell syntax offline; the real npm build, GitHub workflow and VM are not verified here.

## Shared capacity ledger (phase 4)

`host/private-ci-queue.py` implements an operator-local SQLite ledger, not a running factory. It accepts only three fixed intent types: GapForge canary, ShadowOps canary, and Chess frontend with a full source SHA. No arbitrary commands, credentials, network calls, provisioning or dispatch. Admission must still be checked separately immediately before execution. Use an existing 0700 directory on a trusted controller outside job guests:

~~~sh
install -d -m 0700 "$HOME/.local/state/shadowops-ci"
DB="$HOME/.local/state/shadowops-ci/queue.sqlite"
python3 host/private-ci-queue.py --db "$DB" enqueue gapforge-canary-v1
python3 host/private-ci-queue.py --db "$DB" status
python3 host/private-ci-queue.py --db "$DB" claim
~~~

Claim reserves the single shared slot with a one-hour lease identifier. A duplicate active intent returns the existing record. FIFO spans both accounts. Reporting success/failure/unknown moves to cleanup-required, not available. Expired leases become cleanup-required with unknown outcome on the next ledger operation; there is no timer, retry or automatic release. After independently verifying deregistration and destruction of the guest, use `release ID LEASE --guest-destroyed` (operator attestation, not hypervisor verification). Use `report ID LEASE success|failure|unknown` for a non-expired lease; these are manual reports, not independently verified GitHub evidence. Cancel is restricted to queued records. Capacity is 64 queued intents and 2048 total records; no silent history deletion, reviewed archival is a follow-up. SQLite transactions and a unique partial index enforce one active slot under concurrent claims on the same local database. No distributed locks or HA; use local disk, a single trusted controller, and private storage. Do not mount it into guests. A second independent ledger would not share the capacity lock. No changes to production pipelines. The executor repo, canary, host firewall and actual runner lifecycle remain prerequisites.
