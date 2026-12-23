# Protected private R2 staging updates

The first publication workflow binds the isolated staging consumer and R2
bucket exactly once. Subsequent releases must use
`project-private-r2-update.yml`; never rerun the first binding.

1. Produce an explicit admitted web export on the game's protected main.
2. Dispatch the Infra update on exact reviewed main, providing the project
   (`shadowops-black-protocol`), its currently published exact source SHA,
   the intended newer admitted source SHA and confirmation
   `UPDATE_PRIVATE_R2_STAGING`.
3. The update verifies strict forward source ancestry, exact domain
   ownership, existing private bindings and canonical guest denial. It
   rechecks the canonical SHA/UUID/tag before and after the create-only
   runtime upload and before one Worker-only Pages deploy.
4. An exact canonical composite receipt and guest denial on canonical and
   old/new aliases is mandatory. The private release inventory remains
   private. The prior deployment ID is printed before any write, and all
   old R2 bytes remain. An ambiguous write is not retried; inspect the
   canonical receipt and retain the prior deployment for an explicitly
   reviewed rollback, never delete old objects as part of this update.

The compiled Worker serves `/release.json` only after live session
authorization. It contains the pinned source SHA, release identity and
staging authentication contract, not object keys or credentials. The
game browser monitors its embedded export SHA, renews a transient 401
silently once, and offers reload only on user request. A successful
deployment receipt is not authenticated gameplay; confirm a real open
tab sees a real newer release before marking the notification proven.
