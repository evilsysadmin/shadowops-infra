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

## Host dependency preflight

The SSH bootstrap checks the actual GitHub CLI attestation verification flags.
If already supported, it skips package installation. Otherwise it installs gh
using the official signed APT repository, with a pinned published keyring
SHA256 and package-specific repository preference. If the keyring rotates,
update the reviewed checksum; do not disable signature verification.
The bootstrap never authenticates gh or transfers a personal token. Access to
signed image attestations remains a separate authorized operation.

## Verification without GitHub credentials on A1

From the authenticated operator workstation, run
`bash scripts/identity-attestation-bundles.sh PREVIOUS_DIGEST CANDIDATE_DIGEST`.
It downloads the public signed bundles for exactly those image digests into a
private temporary directory. Transfer only the two JSONL files over the existing
trusted SSH connection. The root operator installs them under
`/etc/shadowops/identity-staging/attestations/`, owned by root, directory mode
0700 and file mode 0600; use the hex digest without the sha256 prefix as the
filename. No custom trust root or unsigned receipt is accepted. A1 independently
verifies GitHub's signatures, workflow, main ref, source SHA, repository ID and
subject digest. Network access to the registry and signing trust infrastructure
may still be required. If a local bundle is invalid, do not fall back to online
verification. Without local evidence the existing online path is unchanged.
