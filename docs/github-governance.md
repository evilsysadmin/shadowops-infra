# GitHub governance

`config/github-governance/governance.yml` declares the branch rules wanted on the
default branch of every public ShadowOps repository. `scripts/github_governance.py`
compares that declaration with GitHub and, only when an operator asks, reconciles it.

**Current state: one pilot.** `snooker-of-matthias` has `mode: enforce`; every other
repository has `mode: audit`, so `apply` refuses it. The workflow has no apply path and no
write credential. Merging a change here does not change any GitHub setting.

## What it manages

One ruleset per repository, found by the name in `managed_ruleset`. Nothing else is written:

- Other rulesets and classic branch protection are read, reported and left alone. GitHub
  combines all of them, so an additional ruleset can only add restrictions.
- Rule types that somebody added by hand to the managed ruleset are kept. Bypass actors
  added to it are drift and are removed on the next apply.
- Merge settings, environments, secrets, collaborators and Actions policy are out of scope.

## Commands

| Command | Effect |
| --- | --- |
| `validate` | Checks the YAML offline: unknown or duplicate keys, types, stages |
| `discover` | Lists the checks seen on merged PRs and whether each is safe to require |
| `audit` | Reports drift, existing protection and unclassified public repositories |
| `plan` | Same, plus the digest `apply` needs. Exit 1 if a declared check is unsafe |
| `verify` | Exit 1 if an `enforce` repository drifted. Audit-only ones are not verified |
| `apply` | Creates or updates the managed ruleset of the repositories named with `--repo` |

```sh
GH_TOKEN="$(gh auth token)" python3 scripts/github_governance.py plan --repo snooker-of-matthias
```

`--json` prints the full plan, including the exact request body. Exit 2 means an error.
The script needs Python 3 and PyYAML 6.

## Defaults and overrides

`defaults` applies to every repository. Under `repositories.<name>`, `rules` merges key by
key and `required_checks` replaces the list. `mode: enforce` and check names are rejected in
`defaults`: both decisions belong to one repository. A public repository that is neither
declared nor in `excluded` appears in the inventory section of the report.

This repository and its Actions logs are public. Private repositories are not inventoried,
their existence is not reported, and their names must not be added to the YAML.

## When a check is safe to require

A required check that a PR never emits blocks that PR forever, so the tool combines two
sources and blocks the plan when either raises a reason:

| Reason | Meaning |
| --- | --- |
| `not_observed`, `intermittent` | Missing from some or all of the newest `required_streak` merged PRs |
| `insufficient_history`, `evidence_truncated` | Not enough evidence, or over 100 checks on one PR |
| `never_succeeded` | Only skipped, cancelled or failed runs were seen |
| `path_filtered`, `branch_filtered`, `event_type_filtered` | The trigger does not cover every PR |
| `ambiguous_producer` | Several PR workflows on the default branch emit the same name |
| `no_workflow_on_default_branch` | No current workflow can emit it |

Only pull request runs from GitHub Actions count, and the rule is bound to that app.
Limits: a job with its own `if` can be skipped, and GitHub accepts a skipped check; PRs
opened with `GITHUB_TOKEN` do not start workflows and would wait on required checks.

The first inventory is in
[docs/evidence/github-governance-2026-12-24.md](evidence/github-governance-2026-12-24.md).
Repositories with no required check yet:

- `ShadowOps-black-protocol`: both PR workflows are path-filtered.
- `shadowops-cyber-radar`: `validate` was on all sampled PRs, but its workflow is
  path-filtered, so a documentation PR would never receive it.
- `shadowops-infra` requires only `compose`: several workflows emit `contracts`.

## Moving to `shadowops-ci-gate`

The goal is one stable check name per repository. `ci_gate` moves one step at a time:

| Stage | Required by the managed ruleset |
| --- | --- |
| `none` | `required_checks`, without gate reporting |
| `shadow` (default) | `required_checks`; the report says whether the gate is ready |
| `dual` | `required_checks` and the gate |
| `only` | The gate |

1. Copy the job from `ops/github-governance/templates/shadowops-ci-gate.yml` into the
   workflow that runs on every PR and list all of its required jobs in `needs`. Allow skips
   one job at a time. `needs` cannot cross workflows: call the others with `workflow_call`,
   or stay in `dual`.
2. Wait until the audit reports `ready for ci_gate: dual`, then move to `dual` and apply.
3. Move to `only` when the gate covers every check in the list. The plan needs the gate
   already required live and lists the dropped checks; `apply` needs `--allow-weakening`.
4. Checks required by older rulesets or classic protection stay required. Retire those by
   hand, after comparing them with the managed ruleset.

## Permissions

| Use | Token | Fine-grained repository permissions |
| --- | --- | --- |
| Workflow and read commands | `GH_TOKEN` or `GITHUB_TOKEN` | `contents: read`; the rest is public data |
| `apply` | `GITHUB_GOVERNANCE_TOKEN` | Administration: write, Metadata: read, on the target repositories only |

`apply` ignores `GH_TOKEN` and `GITHUB_TOKEN`, so an ambient login cannot write. Use a
short-lived fine-grained token, keep it in the shell for that session, and never store it in
the repository, a workflow or a command argument. A read token without Administration cannot
see bypass actors; the report says so.

## Enabling a repository

1. In a PR, set `mode: enforce` for one repository. Merge it after review.
2. Run `plan --repo <name>`, review it and copy the digest.
3. Apply exactly that plan:

   ```sh
   read -rs GITHUB_GOVERNANCE_TOKEN && export GITHUB_GOVERNANCE_TOKEN
   python3 scripts/github_governance.py apply --repo <name> --plan-digest <digest>
   unset GITHUB_GOVERNANCE_TOKEN
   ```

   Make the plan with a token that also has Administration access. Otherwise GitHub hides
   the bypass actors from the plan and the digest of an existing ruleset will not match.
4. Run `verify --repo <name>` and confirm that an open PR can still merge.

`apply` stops before writing if the digest, the live ruleset, the mode or a check does not
match. It reads the result back and never retries a write. After an error, run `plan` again.

To roll back, disable or delete the managed ruleset in the repository settings; the
receipt printed by `apply` contains the previous ruleset. Older protection is unaffected.
Returning to `mode: audit` stops reconciliation but leaves the ruleset in place.

An apply workflow would need its own reviewed PR, with a protected environment holding the
credential and a required approval.
