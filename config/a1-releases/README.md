# A1 registered desired releases (staging only)

The two reserved filenames are `registered-tactics.json` and
`registered-tactical.json`. Absence does not authorize removal or reset.
The first Tactical descriptor is a **staging plan-only pilot** for the
owner-installed operator. Its signed bytes do not authorize deployment.
The operator is the sole fixed reader and requires separate owner admission,
a fresh signed Free Tier budget, authenticated predecessor and independent
encrypted backup/restore before any API switch. Player saves remain
read-only until separately verified. Tactics remains absent.

Only canonical schema-1 transaction data validated by
`scripts/a1_registered_release_data.py` is permitted. The signer attests the
exact tracked bytes on protected Infra main; the host obtains those bytes by
SHA and the corresponding public Sigstore bundle by subject digest. No
additional release, Actions artifact, secret, token, command or path is needed.
A signature does not establish runtime admission: the fixed operator must
independently verify lineage, both images, backups, capacity, custody and
authenticated journeys. No credential, backup, session or player data belongs
in this directory.
