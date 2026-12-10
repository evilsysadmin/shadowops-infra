# ShadowOps project onboarding

The declarative staging catalog lives in `config/projects/`. Identity's
existing platform contract remains authoritative for registered audiences and
origins. The project descriptor links that contract to source access, delivery
and optional application services. It contains references to secret names only,
never secret values.

## First slice: deterministic offline plan

```sh
python3 scripts/project_onboarding.py tactical-shadowops
```

This validates the entire project catalog, rejects duplicate resource ownership
and emits ordered phases. It does not read cloud inventory, deploy, grant
authority or confirm live readiness. A plan with `not-checked` phases is not
evidence of a functioning environment.

Tactical is the pilot for issue #837. Its current protected source token and
provisioned Vault credential will be reused in later reconciliation. Backend
and Mongo persistence are explicitly deferred so the first playable staging
release does not depend on them.

## Next slices

Wire common read-only inventory adapters, shared Identity activation with
signed image and rollback checks, and existing protected delivery adapters.
Use one approved operation, resume safely after failure, preserve existing
consumers and reject ambiguous ownership. Do not copy another game-specific
privileged operator. Keep production out of scope. Migrate earlier projects
only after parity is demonstrated.

## Central release discovery contract

The shared `release_inventory(project, reader=...)` adapter observes the registered
repository's exact current main and matching successful push runs. It is read-only,
rechecks main after discovery, and never treats an arbitrary green workflow as
artifact admission or deployment proof. The caller must supply a repository-scoped
reader; existing Tactical admission remains authoritative. Next: explicit standard
CI/artifact contract, common scoped credential provider and a bounded central
reconciler. Prefer eliminating per-game long-lived dispatch PATs rather than copying
the Tactical wakeup workflow. Issue #837 owns the migration. Keep existing delivery
paths until a second project proves parity.

### Shared admission core

Tactical and Bridge Squad use `project_release_admission` for exact-main CI and
artifact metadata evidence, with their existing workflow/job/artifact names,
size ceilings and package verifiers preserved. Bridge Squad retains strict
repository and artifact-run binding; Tactical retains its existing metadata
compatibility until real evidence supports stricter binding. New profiles use
strict defaults. This is not a shared publisher or a credential migration.
