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
test/build scripts; they are not implemented execution recipes yet. Run the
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
