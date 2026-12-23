# Portal staging: catalogue art

The cover art illustrates the games' themes, rather than representing captured gameplay.

| Cover | Provenance |
| --- | --- |
| Chess Studio | Original generated editorial concept inspired by the documented War Room and castle visual language. |
| Chronicles of Matthias | Original generated fantasy environment concept inspired by the documented first-person exploration RPG. |
| Star Adventures | Original generic science-fiction exploration concept; no third-party franchise assets. |
| Tactical ShadowOps | Owner-supplied, already-public hideout artwork, source: https://pub-f0be1794299649a098887e77cc80047e.r2.dev/art/hideout/v1/hideout-crew.webp . Resized for the catalogue; original R2 object unchanged. |
| Football of Matthias | Original editorial football illustration at dusk. |
| Pawn Action | Original pixel-art industrial scene. |
| Billiards of Matthias | Original editorial billiards hall illustration. |
| Matthias Bridge Squad | Original four-player card table illustration. |

Each file is encoded as an optimized WebP, max 250 kB, total 922,696 bytes. The owner uploaded the files to the public-read-only R2 bucket https://pub-d97de448cf194111b3cef5f673abf96f.r2.dev/art/landing/v1/. Builds fetch those exact objects without credentials, validate media type, exact length and SHA-256, then Vite bundles each as a content-addressed static asset through the protected portal. Generated binaries are gitignored. No browser external request, credential forwarding or new Worker policy. Preserve the v1 objects for exact rebuilding; create a new prefix and update pinned digests when replacing art. An unavailable or altered object blocks a cold build before any deployment, leaving the previous protected release live. Existing exact local copies can be reused. CI hands the exact generated covers to its browser job with the other art. The initial cover is eager, the rest lazy. The catalogue remains a list of native staging-only links even when images are absent. The remaining two entries keep text-first cards until original or approved artwork is ready. Production and preview remain on the existing observatory.
