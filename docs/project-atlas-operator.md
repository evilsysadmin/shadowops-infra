# Shared staging Atlas operator

The existing trusted host installer installs a root-only
`shadowops-identity-atlas-project` entrypoint from the same source as the
legacy Radar operator. It accepts explicit reviewed project names, an existing
staging Vault reference, and an exact previous/candidate release pair. It does
not accept arbitrary paths, tags, commands or production targets. The legacy
Radar invocation remains unchanged.

This is a manual authorized host operation, not a workflow-dispatch or
self-service activation. Use the existing reviewed SSH installation path.
Installation alone does not activate a consumer. The host still needs both
signed images, current restore evidence, exact live predecessor observation
and unchanged Vault custody. Rollback uses the actual previous image and
configuration. Never substitute guessed release metadata.

Current reviewed projects: Tactical and CyberRadar. This is a migration bridge;
the final catalog-driven admission and protected onboarding workflow remain
tracked in #837. Do not add a per-project privileged executable.

The existing policy permits Tactical after the legacy, Snooker or StarAdvs
Atlas mount; a different live predecessor blocks activation. No new sudoers
rule is added.
