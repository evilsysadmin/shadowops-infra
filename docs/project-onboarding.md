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
