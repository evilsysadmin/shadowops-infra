# Standard game staging notification (event-driven)

Infra owns the reusable workflow `.github/workflows/game-staging-signal.yml`.
Games retain a minimal `workflow_run` adapter pinned to a reviewed Infra commit.
Pilot: Pawn Action. Fixed routes also support Football (both required source CI
workflows), Snooker, Tactical and Bridge Squad (private candidate only). Route registration is not activation: each
adapter must pin a reviewed Infra commit and prove delivery before old triggers
are retired.

A successful push CI on the registered current main wakes the adapter. The
shared workflow checks the original GitHub event, same source repository,
branch, exact workflow path and current SHA. A stale event is a no-op.
The route allowlist in Infra maps repository + CI path to a fixed publisher.
Callers cannot provide arbitrary target workflows, refs, operations or SHAs.
The existing publisher independently repeats source admission, artifact,
ancestry, concurrency, protected delivery and live verification. Notification
success is not deployment success.

The caller supplies only the named `infra_actions_token` secret using the
existing `SHADOWOPS_INFRA_ACTIONS_TOKEN` contract. Verify its actual presence
and scope during rollout: Actions write restricted to Infra. Ordinary per-repo
GITHUB_TOKEN cannot dispatch across repositories. Never use secrets: inherit,
Cloudflare, R2, OCI or Identity credentials in a game. A reusable workflow is
not a secret broker: a caller token with Actions write may dispatch other Infra
workflows, so every publisher's independent authorization gates remain mandatory.

Example adapter (replace REVIEWED_INFRA_SHA with the reviewed 40-hex commit):

```yaml
name: Signal staging after green main CI
on:
  workflow_run:
    workflows: ['Pawn Action · Godot / Web CI']
    types: [completed]
    branches: [main]
permissions:
  contents: read
  actions: read
jobs:
  signal:
    uses: evilsysadmin/shadowops-infra/.github/workflows/game-staging-signal.yml@REVIEWED_INFRA_SHA
    secrets:
      infra_actions_token: ${{ secrets.SHADOWOPS_INFRA_ACTIONS_TOKEN }}
```

Notification is off by default. After verifying the approved credential scope
and pinning the reviewed Infra revision, explicitly set
`SHADOWOPS_STAGING_AUTO_RELEASE=enabled` in the game repository to start the
pilot. Remove the variable or set it to `disabled` to suspend notifications.
Manual dispatch remains available. Do not retry an uncertain dispatch
automatically; inspect the publisher run and live predecessor.

## Bridge Squad: private candidate handoff only

The fixed Bridge Squad route accepts successful current-main push completion
of `pages.yml` and requests `bridgesquad-source-admission.yml` without
inputs. That workflow independently admits the exact green source, seals and
tests the private candidate, and may archive it. It does not activate staging,
bind credentials, change DNS or publish production. The separate protected
activation workflow remains manual. Keep the existing daily candidate fallback
until an opted-in source adapter proves an actual event-driven sealed candidate
(or a verified existing exact source/Infra pair); then retire that fallback.
Do not interpret notification success as activation or deployment.

## Activation and recovery checklist

An authorized repository operator must explicitly activate each admitted
game. For example, after verifying the existing credential's scope:

```sh
gh variable set SHADOWOPS_STAGING_AUTO_RELEASE --body enabled --repo evilsysadmin/football-of-matthias
gh variable set SHADOWOPS_STAGING_AUTO_RELEASE --body enabled --repo evilsysadmin/snooker-of-matthias
```

Check that the named Actions secret exists in the source repository and is
restricted to Infra Actions dispatch. Do not copy secret values into logs,
PRs or documentation. A skipped signal is not a successful handoff: inspect
the opt-in variable and trusted event guards. A failed signal requires explicit
recovery; inspect the target workflow before retrying an ambiguous request.
Verify a real current-main green push, the signal's dispatch receipt, the
independently admitted publisher run, and the staged source SHA before
retiring any old trigger. Read-only health monitoring remains separate.

CI guards the already-contracted publishers against reintroducing schedule
triggers. Extend that guard with each verified migration.

## Expand and contract

Inspect each game's actual CI, current staging publisher, authentication,
admission and idempotence before adding its fixed route. Test new routes offline.
Pin the adapter to the reviewed Infra revision, verify a real green push reaches
the publisher and exact staged SHA, then retire only the redundant old trigger.
Staging delivery is event-driven: retire scheduled deployment reconciliation
once the real event path is proven. Retain manual dispatch for recovery; make
handoff failures visible instead of relying on a cron to conceal them. For
Football listen to both source CI workflows. The shared revision now checks the
other workflow once using source-only Actions read, before requesting delivery.
An incomplete sibling is a successful deferred signal; either completion can
arrive last. Concurrent completions can still dispatch twice, so this is not
an exactly-once guarantee. Infra admits only when both required job sets and
immutable artifact are independently proven green for the exact current SHA.
Existing adapters pinned to older revisions are unaffected. Any adapter adopting
this new shared revision must grant `actions: read` alongside `contents: read`
and have its exact reviewed blob recorded in the onboarding registry. Do not alter production release
trains or read-only health monitoring. Evolve the common workflow in Infra and
explicitly promote reviewed pins across adopters.
