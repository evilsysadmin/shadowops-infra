# Cyber Radar — source admission (read-only)

Source: evilsysadmin/shadowops-cyber-radar. Infra owns any future private Pages deployment; Radar owns the static source and green CI artifacts.

The independent verifier admits evidence only for the exact protected main SHA, successful Radar CI push and completed required steps, and a unique unexpired SHA-addressed artifact with GitHub SHA-256 digest. Inputs to admit() must come from authenticated GitHub API reads (including a fresh final branch read); the included fixed-origin API client acquires them using GH_TOKEN, without redirects. It does not enforce branch rules beyond GitHub's protected flag. Required review/check policy must still be verified separately before publishing.

Read-only live preflight (use an authorized read-only token in the environment):

```sh
python3 scripts/radar_source_admission.py check-current
python3 scripts/radar_source_admission.py check FULL_SHA
```

Rejects incomplete inventories, newer non-green CI runs and changes to main during admission. No fallback to stale successes. No artifact download is performed by this command.

Verify an already downloaded ZIP using its trusted GitHub digest:

```sh
python3 scripts/radar_source_admission.py verify-zip radar.zip FULL_SHA sha256:DIGEST
```

The independent exact file allowlist excludes editorial pages, drafts, source-provided Workers, and arbitrary extra paths. The ZIP digest, source SHA and manifest hashes must match. No extraction, DNS, Pages, Identity, or cloud changes are performed.

Outstanding: protection policy on Radar main; live verification of the metadata client against protected main; isolated ShadowOps ID audience/credential; audited edge gate for the canonical host and alias denial; private Pages/DNS provisioning and guest/authenticated smoke. Do not enable deployment before these are complete. The intended canonical staging hostname remains a proposal, not a provisioned address.
