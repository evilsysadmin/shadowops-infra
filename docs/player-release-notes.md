# ShadowOps player-facing release notes

The update notice should explain what a player gets, not expose commit messages,
PR titles, internal incidents or private repository metadata. Notes are optional
information, never release admission or permission to reload a game.

## Contract v1

The game can ship an optional root asset named `release-notes.json` in the
same immutable distribution as its existing release receipt. At build time,
stamp the exact source SHA already used for the candidate. Example (synthetic):

```json
{
  "schema": 1,
  "source_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "entries": [
    {"id": "inventory-overlay", "kind": "improvement", "text": "El almacén se abre sin salir de la estancia."},
    {"id": "inventory-mobile-scroll", "kind": "fix", "text": "El botón Cerrar vuelve a estar accesible en móvil."}
  ]
}
```

- Maintain a small, newest-first journal of reviewed player-facing entries in
  the game repository. Stable unique IDs allow a player returning after several
  versions to see entries missing from the journal embedded in their running
  bundle. Do not edit an existing ID into a different change. Retain at most 12
  entries, 160 Unicode characters per text and 4096 bytes on the wire.
- Kinds: `new`, `improvement`, `fix`. Plain text only; no URLs, HTML, external
  fetching, private data, automatic commit messages, credentials, or detailed
  security findings. Write the Spanish player-facing summary during PR review.
- Use the existing exact-SHA manifest/publisher. For protected-web-v1, the file
  is covered by the existing SHA-256/size table in `release.json`; no release
  schema change, new public artifact, external service, or new token is needed.
  The initial optional path is admitted only by the Tactical source adapter.
  Invalid or mismatched notes in a candidate are rejected before extraction.
  Historical candidates without notes remain valid and rollback-able.

## Browser behavior

Compare the existing protected release receipt with the running build as
before. If it differs and its file manifest includes the notes asset, fetch that
same-origin path with no-store, same-origin credentials, redirects disabled,
and an eight-second timeout. Bound the body, verify size and SHA-256 against the
already observed receipt and require its exact source SHA. Never treat notes as
proof that a release exists. If notes are absent, malformed, unavailable, stale,
or the receipt changes between reads, show the ordinary update notice anyway.
Never force a reload or change authentication or save behavior.

Show up to 3 new entries relative to the running bundle's known IDs; optionally
expand to the remaining bounded entries. For a legacy client without its prior
journal, label these as **Novedades recientes**, not an exhaustive diff. If
there are no new reviewed notes, do not claim no changes: show the ordinary
notice with an honest fallback. Render text with textContent, not innerHTML.
Keep dismiss/reload semantics and gameplay safe points unchanged.

## Incremental adoption

1. Deploy this backwards-compatible package support without a game change.
2. Tactical pilot: genuine source build, notes from reviewed player-facing
   history, browser regression covering new/old/missing/racing/malformed
   metadata and desktop/mobile notice; verify real protected staging.
3. Extend the existing adapters game by game (Pawn Action, Star Adventures,
   Football, Chess Studio, Snooker, Bridge Squad, Chronicles, Black Protocol,
   Tactics of Matthias), then portal if useful. Each must preserve its own
   immutable manifest, safe reload, routing and rollback gates. Private-R2
   Godot/Vite adapters explicitly need a bounded path+MIME policy; no fallback
   to public Pages or generic JSON path allowance. No migration of deploy
   standards, provider changes, or production writes in this feature rollout.

## Black Protocol (private R2 Godot)

El perfil Godot admite únicamente el fichero opcional exacto `release-notes.json`
para Black Protocol. El candidato valida tamaño, esquema y SHA antes de publicar;
el fichero participa en el identificador de contenido y el recibo privado de
`/release.json` incluye solo su hash y longitud. No expone claves ni rutas de R2.
La descarga pasa por el mismo control de sesión, sin caché ni acceso anónimo.
Los candidatos y Workers anteriores sin notas conservan sus bytes y recibos.
El cliente debe tolerar ausencia o fallo de notas sin impedir Actualizar.

## Pawn Action (private R2, navigation-bound release)

El export incluye `release-notes.json` opcional y el SHA de fuente exacto.
Infra valida el esquema común y el límite de tamaño antes de publicar; el hash
de contenido de la versión incluye las notas. El Worker compila desde el
candidato revalidado sólo el ID de release, SHA, hash y longitud de las notas.
`/release-notes.json` se sirve únicamente si esa prueba coincide con el
release que tiene enlazado el Worker, después de comprobar la sesión viva.
La cabecera de release debe coincidir con la observada en el HEAD de la
navegación actual; el navegador comprueba hash, longitud y SHA. Los campos
son informativos y no autorizan la publicación ni la recarga.
El antiguo release sin notas mantiene la ruta cerrada; no cambia
`/release.json`, la renovación de sesión ni la protección contra aliases.

## Star Adventures (existing protected Pages)

El empaquetador de Infra vuelve a calcular `player_notes` (SHA-256 y bytes)
para el manifiesto `release.json` sólo si hay un `release-notes.json` válido.
La preparación y revalidación del candidato verifican ambos contra el SHA de
fuente exacto. Los paquetes antiguos sin fichero ni recibo siguen siendo
admisibles. El Worker existente, sin nuevos permisos ni cambios de identidad,
protege el mismo origen; la publicación comprueba GET y HEAD de las notas
sin sesión tanto en el dominio canónico como en los aliases. El navegador
muestra primero el aviso habitual y compara los IDs conocidos al recibir las
notas; conserva el guardado y la recarga manual. No cambia el transporte ni
la política de publicación existente.

La transición inicial de Infra tiene una sola excepción de publicación, registrada
con SHA de padre exacto, SHA de juego ya publicado y ejecución verificada.
Esa ejecución sigue compilando y verificando el candidato anterior sin notas,
pero no entrega un artefacto al publicador; no reemplaza ni retira la versión
existente. Cualquier otro push o dispatch de juego usa la entrega normal.

## Football of Matthias

El manifiesto público de versión incluye un recibo informativo opcional de
SHA-256 y bytes. No cambia la tabla `files` del runtime Godot. El paquete
de entrega valida el fichero de notas, su SHA de fuente y su recibo antes
de publicar; la comprobación de release pública verifica el mismo recibo.
Las notas siguen en el origen de Pages protegido por el Worker existente,
y el navegador las obtiene con la sesión vigente. El aviso compacto y la
recarga manual solo en el vestuario se conservan; el partido Godot no se
reinicia desde el mánager.

## Snooker / Billiards

El ZIP de Vite permite únicamente el fichero opcional exacto de novedades
además de los recursos ya admitidos. Infra comprueba esquema, SHA de fuente
y límite antes de extraerlo, y después el recibo de hash y longitud de la
tabla `files` del manifiesto protegido. El Worker no cambia; las comprobaciones
anónimas incluyen el nuevo fichero también en aliases. El navegador usa la
misma recuperación de sesión para el manifiesto, nunca una nueva autenticación
para las notas opcionales, y mantiene el aviso oculto durante cualquier tiro.

## Chronicles of Matthias

La compilación de staging activa explícitamente el fichero opcional de notas
con un recibo de hash y longitud. El contrato de Infra valida esquema, SHA
inmutable y bytes del fichero, después compara ese recibo con el manifiesto
HTTPS realmente publicado antes de emitir la evidencia de staging. Los
paquetes antiguos siguen siendo válidos sin fichero ni recibo; el build de
producción continúa sin este fichero. Las notas son texto público revisado
(sin datos de cuenta), y conservan la recarga confirmada y el guardado
existentes. No cambia el nivel de protección del transporte Pages ni de sus
aliases históricos.

## Tactics of Matthias

El perfil privado Vite admite únicamente el fichero opcional exacto de notas
para Tactics y verifica el mismo esquema, SHA, hash y longitud que Black
Protocol. Los paquetes anteriores siguen siendo válidos. El Worker existente
sirve el fichero solo tras autorización y publica su recibo mínimo. No cambia
el DNS, la identidad, el backend, los permisos ni la primera publicación:
la activación de Tactics sigue su proceso separado y sus comprobaciones.
## Bridge Squad

El adaptador de staging obtiene el diario opcional del SHA exacto ya admitido,
lo valida y añade un aviso independiente al HTML sellado. El original se
reconstruye y compara por hash; los recursos adicionales solo se sirven tras
la sesión ShadowOps ID existente y también se comprueban en aliases. Los
paquetes antiguos siguen conservando sus tres archivos originales. El aviso
no fuerza la recarga ni la autenticación, y advierte de una partida en curso.
El paquete y el flujo de producción siguen intactos.

La entrega rutinaria de Bridge puede solicitarse mediante el dispatcher owner:
`/shadowops staging bridge-release <infra-main-sha> <bridge-main-sha>`.
El nuevo modo exige un proyecto ya provisionado, proof vinculado y denegación
anónima observada, vuelve a comprobar ambas revisiones antes de publicar y
no provisiona, no modifica DNS, no toca Vault ni actualiza credenciales. Si el
SHA ya coincide, no escribe; esa observación no sustituye una comprobación
independiente del contenido autenticado. El modo `activate` original queda
separado para el onboarding explícito. No se toca producción.

Para volver a verificar una publicación ya realizada sin desplegar otra vez:
`/shadowops staging bridge-release-audit <infra-main-sha> <bridge-main-sha>`.
El workflow solo consulta el estado y exige SHA exacto y denegación del Worker
(404 con cuerpo exacto en aliases, 401 canónico). Una respuesta transitoria de
transporte/proveedor se reintenta de forma acotada; cualquier respuesta de acceso
inesperada falla con host, ruta, método y estado, sin mostrar cuerpos ni tokens.
