# Staging Identity: delegated image-only upgrade

The existing OCI Run Command agent is unprivileged. Its new narrow sudo
entrypoint accepts **only** four immutable image fields and the upgrade
verb. No general sudo, Docker, shell, caller-controlled project, path or Vault.
The operator derives the owning project from the exact observed active mount
of shared staging Identity and the installed, byte-verified registration
catalog. No project or mount may be provided by the caller. The two existing
shared invitation and lifecycle-enabled mounts keep the fixed Black Protocol
anchor; legacy, incomplete writer, unknown and ambiguous mounts fail closed.
It never activates a project or modifies config, consumers, credentials or
production. The selected root operation still verifies active custody and the
exact mount again under the existing Atlas lock.

A one-time reviewed root bootstrap installs the wrapper and exact sudoers
rule via the existing `host/install-identity-staging.sh` operator mechanism.
This cannot safely be bootstrapped by the existing unprivileged agent.
After that, image upgrades need no SSH. Root code remains pinned; the new
wrapper fetches only the fixed GitHub main tracking ref and compares ancestry
and reader compatibility (either no relevant source change since the exact
running predecessor, or the installed reviewed reader revision already
matches the candidate). It never checks out or installs fetched code.
The candidate must descend from the exact running source and be admitted on
protected main. The established root operator still independently verifies the
signed image and exact digest, current release, encrypted backup/restore,
active custody, shared host, health, callbacks, unchanged configuration and
verified rollback. An incompatible reader change remains an explicit reviewed
host-policy upgrade, not a way to run arbitrary Git code as root.

The workflow adapter uses the existing staging environment
and adopted A1 only, share `shadowops-oci-host-operations` concurrency, accepts
an exact owner-validated dispatcher request, correlates a single OCI command
with an exact receipt and independently verifies the public release afterward.
Never retry an ambiguous command or assume that OCI transport success is
application success. A pending transition or unverified rollback stops.

The dispatcher command is `/shadowops staging identity-upgrade INFRA_SHA OLD_SHA OLD_DIGEST NEW_SHA NEW_DIGEST`; only the configured owner issue and an immutable owner comment are allowed. The child rechecks that evidence and the exact running source before OCI. It succeeds only on the exact root receipt plus an independent HTTPS release check.
