// Review-only Pawn Action staging candidate: authenticated, private R2 delivery.
// DO NOT deploy this Worker until a dedicated non-public R2 bucket exists.
// No public assets URL, no env.ASSETS, no public CDN fallback.
import {authorizeRequest, IdentityDenied, forwardPresence} from './identity-gate.mjs';
import {handleSessionExchange} from './session-exchange.mjs';
import {SCRIPT_PATH, REFRESH_SCRIPT_PATH, loginPage, sessionScript} from './browser-auth.mjs';

const HOST = 'staging.pawnaction.shadowops.dpdns.org';
const PREFIX = 'pawn-action/releases/';
const RELEASE = /^[a-f0-9]{16}$/;
const MAX_OBJECT_BYTES = 128 * 1024 * 1024;
// Filled only from an exact, offline-validated candidate by the Worker packager.
const PLAYER_NOTES = null;
const NOTES_FILE = 'release-notes.json';
const FILES = Object.freeze({
  'index.html': 'text/html; charset=utf-8',
  'index.js': 'text/javascript; charset=utf-8',
  'index.wasm': 'application/wasm',
  'index.pck': 'application/octet-stream',
  'index.png': 'image/png',
  'index.icon.png': 'image/png',
  'index.apple-touch-icon.png': 'image/png',
  'index.audio.worklet.js': 'text/javascript; charset=utf-8',
  'index.audio.position.worklet.js': 'text/javascript; charset=utf-8',
  'release-notes.json': 'application/json; charset=utf-8',
});
// Exact review-only overlays. Separate binding; no arbitrary R2 key construction.
const ART_FILES = Object.freeze({
  '/art/matthias/pistol_vertical_v1.webp': 485482,
  '/art/matthias/pistol_vertical_v2.webp': 487510,
  '/art/matthias/pistol_diagonal_v1.webp': 509542,
  '/art/matthias/crouch-walk-v6/pistol.png': 103104,
  '/art/matthias/crouch-walk-v6/machinegun.png': 101641,
  '/art/matthias/crouch-walk-v6/shotgun.png': 104900,
  '/art/matthias/crouch-walk-v6/panzerfaust.png': 108689,
});
const SECURITY = Object.freeze({
  'Cache-Control': 'private, no-store, max-age=0, no-transform',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Embedder-Policy': 'require-corp',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Content-Security-Policy': "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'self' blob: 'unsafe-inline' 'wasm-unsafe-eval'; connect-src 'self' https://assets.chess-studio.shadowops.dpdns.org; worker-src 'self' blob:; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'",
});
function json(body, status, method = 'GET') {
  return new Response(method === 'HEAD' ? null : JSON.stringify(body), {
    status, headers: {...SECURITY, 'Content-Type': 'application/json; charset=utf-8'},
  });
}
function canonical(url) {
  return url.protocol === 'https:' && url.hostname === HOST && !url.port &&
    !url.username && !url.password && !url.search && !url.hash;
}
function fileForPath(pathname) {
  const file = pathname === '/' ? 'index.html' : pathname.slice(1);
  if (file === NOTES_FILE && !PLAYER_NOTES) return null;
  // Only the reviewed Godot Web export and optional pinned player notes. A future
  // asset-list expansion must be reviewed; no arbitrary release.json/pointers.
  return Object.hasOwn(FILES, file) && (pathname === '/' || pathname === '/' + file) ?
    file : null;
}
function privateBucket(env) {
  return env?.PAWN_ACTION_PRIVATE_R2;
}
function releaseConfig(env) {
  return typeof env?.PAWN_ACTION_PRIVATE_RELEASE === 'string' &&
    RELEASE.test(env.PAWN_ACTION_PRIVATE_RELEASE) ? env.PAWN_ACTION_PRIVATE_RELEASE : null;
}
async function readPrivateAsset(env, file, method) {
  const bucket = privateBucket(env);
  const revision = releaseConfig(env);
  // R2 bindings must be a dedicated bucket with NO public access and no
  // r2.dev/custom domain. That inventory is a separate deployment preflight.
  if (!revision || !bucket || typeof bucket.get !== 'function' ||
    typeof bucket.head !== 'function') return json({error: 'access_unavailable'}, 503, method);
  if (file === NOTES_FILE && PLAYER_NOTES?.release !== revision)
    return json({error: 'access_unavailable'}, 503, method);
  const key = PREFIX + revision + '/' + file;
  let object;
  try {
    object = method === 'HEAD' ? await bucket.head(key) : await bucket.get(key);
  } catch {
    return json({error: 'access_unavailable'}, 503, method);
  }
  if (object === null || object === undefined) return json({error: 'not_found'}, 404, method);
  if (!Number.isSafeInteger(object.size) || object.size <= 0 ||
      object.size > MAX_OBJECT_BYTES ||
      (method !== 'HEAD' && (!object.body || typeof object.body.getReader !== 'function'))) {
    return json({error: 'access_unavailable'}, 503, method);
  }
  // R2 streams are length-bound by their own metadata. Do not set a
  // synthetic Content-Length on a streamed Worker Response.
  const headers = {...SECURITY, 'Content-Type': FILES[file]};
  if (file === NOTES_FILE) {
    if (object.size !== PLAYER_NOTES.bytes) return json({error: 'access_unavailable'}, 503, method);
    headers['X-Pawn-Action-Release'] = revision;
    headers['X-ShadowOps-Source-Sha'] = PLAYER_NOTES.source_sha;
    headers['X-ShadowOps-Notes-Sha256'] = PLAYER_NOTES.sha256;
    headers['X-ShadowOps-Notes-Bytes'] = String(PLAYER_NOTES.bytes);
  }
  // Identify the exact authenticated document that booted, not a later
  // pointer lookup. Navigation Timing exposes this Server-Timing metric
  // to the same-origin game; HEAD can compare the current admitted release.
  if (file === 'index.html') {
    headers['Content-Security-Policy'] = SECURITY['Content-Security-Policy'].replace(
      "connect-src 'self' https://assets.chess-studio.shadowops.dpdns.org;",
      "connect-src 'self' https://assets.chess-studio.shadowops.dpdns.org https://id-staging.shadowops.dpdns.org;");
    headers['X-Pawn-Action-Release'] = revision;
    headers['Server-Timing'] = 'pawn-release;desc="' + revision + '"';
  }
  return new Response(method === 'HEAD' ? null : object.body, {status: 200, headers});
}
async function readPrivateArt(env, path, method) {
  const bucket = env?.PAWN_ACTION_ART_R2;
  if (!bucket || typeof bucket.get !== 'function' || typeof bucket.head !== 'function')
    return json({error: 'access_unavailable'}, 503, method);
  // Only caller-admitted exact paths are ever resolved in this separate bucket.
  const key = path.slice('/art/'.length);
  let object;
  try {
    object = method === 'HEAD' ? await bucket.head(key) : await bucket.get(key);
  } catch {
    return json({error: 'access_unavailable'}, 503, method);
  }
  if (object == null) return json({error: 'not_found'}, 404, method);
  if (object.size !== ART_FILES[path] ||
      (method !== 'HEAD' && (!object.body || typeof object.body.getReader !== 'function')))
    return json({error: 'access_unavailable'}, 503, method);
  // Godot independently verifies the full pinned SHA-256 before decoding.
  return new Response(method === 'HEAD' ? null : object.body, {
    status: 200, headers: {...SECURITY, 'Content-Type': path.endsWith('.webp') ? 'image/webp' : 'image/png'},
  });
}
// Exact same-origin telemetry route, never an asset or session-renewal
// pathway. Its small finite phase is the only browser-provided field.
async function handlePresence(request, env, options) {
  if (request.method !== 'POST') return json({error: 'method_not_allowed'}, 405, request.method);
  if (request.headers.get('Origin') !== 'https://' + HOST ||
      (request.headers.has('Sec-Fetch-Site') && request.headers.get('Sec-Fetch-Site') !== 'same-origin') ||
      request.headers.has('Authorization') || request.headers.has('Content-Encoding'))
    return json({error: 'request_denied'}, 403);
  if (request.headers.get('Content-Type') !== 'application/json' || !request.body)
    return json({error: 'invalid_presence'}, 400);
  const reader = request.body.getReader(), decoder = new TextDecoder('utf-8', {fatal:true});
  let bytes = 0, text = '', value;
  try {
    for (;;) {
      const part = await reader.read();
      if (part.done) break;
      bytes += part.value.byteLength;
      if (bytes > 128) { await reader.cancel(); return json({error: 'invalid_presence'}, 400); }
      text += decoder.decode(part.value, {stream:true});
    }
    value = JSON.parse(text + decoder.decode());
  } catch { return json({error: 'invalid_presence'}, 400); }
  finally { reader.releaseLock(); }
  if (!value || Array.isArray(value) || typeof value !== 'object' ||
      Object.keys(value).length !== 1 || !Object.hasOwn(value, 'phase') ||
      !['lobby','playing','results'].includes(value.phase))
    return json({error: 'invalid_presence'}, 400);
  try {
    await forwardPresence(request, env, value.phase, options);
    return new Response(null, {status:204, headers:SECURITY});
  } catch (error) {
    const status = error instanceof IdentityDenied ? error.status : 503;
    return json({error: status === 401 ? 'authentication_required' : 'presence_unavailable'}, status);
  }
}
async function handle(request, env, options = {}) {
  let url;
  try { url = new URL(request.url); }
  catch { return json({error: 'not_found'}, 404, request.method); }
  if (!canonical(url)) {
    // The IdP's pinned return target is /?shadowops=central. Admit only
    // this exact landing marker, never queries on protected game assets.
    const callback = url.protocol === 'https:' && url.hostname === HOST &&
      !url.port && !url.username && !url.password && !url.hash &&
      url.pathname === '/' && url.search === '?shadowops=central' &&
      ['GET', 'HEAD'].includes(request.method);
    return callback ? loginPage(401, request.method) :
      json({error: 'not_found'}, 404, request.method);
  }
  if (url.pathname === SCRIPT_PATH || url.pathname === REFRESH_SCRIPT_PATH) {
    return ['GET', 'HEAD'].includes(request.method) ?
      sessionScript(request.method) :
      json({error: 'method_not_allowed'}, 405, request.method);
  }
  if (url.pathname === '/_shadowops/status' && (request.method === 'GET' || request.method === 'HEAD')) {
    return json({application: 'pawn-action', environment: 'staging',
      state: 'candidate_not_deployed', game_ready: false}, 200, request.method);
  }
  if (url.pathname === '/api/pawn-action/presence') return handlePresence(request, env, options);
  if (url.pathname === '/api/pawn-action/session') {
    return handleSessionExchange(request, env, options);
  }
  const file = fileForPath(url.pathname);
  const art = Object.hasOwn(ART_FILES, url.pathname);
  if (!file && !art) return json({error: 'not_found'}, 404, request.method);
  if (!['GET', 'HEAD'].includes(request.method)) {
    return json({error: 'method_not_allowed'}, 405, request.method);
  }
  try {
    await authorizeRequest(request, env, options);
  } catch (error) {
    const status = error instanceof IdentityDenied ? error.status : 503;
    // Anonymous home needs a way to exchange the central SSO cookie for
    // the short server-only host cookie. Never return any Godot bytes here.
    if (file === 'index.html') return loginPage(status, request.method);
    return json({error: status === 401 ? 'authentication_required' : 'access_unavailable'}, status, request.method);
  }
  // Never accept partial transfers: every chunk must come through a newly
  // verified session. Godot's original nine-file export uses full fetches.
  if (request.headers.has('Range')) return json({error: 'range_not_supported'}, 416, request.method);
  return art ? readPrivateArt(env, url.pathname, request.method) : readPrivateAsset(env, file, request.method);
}
export default {fetch: handle};
