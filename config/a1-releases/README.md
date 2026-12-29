# A1 registered desired releases (staging only)

The two reserved filenames are `registered-tactics.json` and
`registered-tactical.json`. Both are deliberately absent until the common
owner-installed operator, independent backup/restore and authenticated
admission are ready. Absence does not authorize removal or reset. No live
writer reads this directory yet.

Only canonical schema-1 transaction data validated by
`scripts/a1_registered_release_data.py` is permitted. The signer attests the
exact tracked bytes on protected Infra main; the host obtains those bytes by
SHA and the corresponding public Sigstore bundle by subject digest. No
additional release, Actions artifact, secret, token, command or path is needed.
A signature does not establish runtime admission: the fixed operator must
independently verify lineage, both images, backups, capacity, custody and
authenticated journeys. No credential, backup, session or player data belongs
in this directory.
