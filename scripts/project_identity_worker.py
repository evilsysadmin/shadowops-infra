"""Offline compiler for a standalone protected-web staging Identity Worker.

The reviewed template is trusted Infra code. Rendering does not provision a
credential, activate an audience, attest the Worker, or authorize publication.
"""
import re
import sys
import project_onboarding as onboarding

ROOT = onboarding.ROOT
TEMPLATE = ROOT / "edge/protected-web-identity-gate.template.mjs"
SAVE_RELAY = ROOT / "edge/tactical-save-relay.fragment.mjs"
TOKEN = re.compile(r"__CFG_([A-Z_]+)__")
COUNTS = {'HOST':1,'COOKIE':1,'BINDING':1,'AGENT':2,'API_PREFIX':5,'LOGIN_QUERY':1,'AUDIENCE_LITERAL':3,'ERROR_HEADER':1,'TITLE':1,'LABEL':1,'ACCESS_COPY':1,'FOOTER':1,'HOST_COMMENT':1}


def render(descriptor, identity):
    output = render_template(template_values(descriptor, identity))
    return with_tactical_saves(output) if descriptor["project"] == "tactical-shadowops" else output


def with_tactical_saves(output):
    """Add the private save relay to Tactical only; every other game is unchanged."""
    fragment = SAVE_RELAY.read_bytes()
    session = b"return json({subject:claims.sub,expires_at:claims.exp,identity:'tactical'}"
    entry = b"export async function handle(request,env,options={}){"
    route = b"  if(request.method==='POST'&&formPath(url.pathname)){\n   if(url.search||"
    if output.count(session) != 2 or output.count(entry) != 1 or output.count(route) != 1:
        raise onboarding.OnboardingError("Unexpected Tactical save relay contract")
    output = output.replace(session, b"return json(sessionBody(claims,env)")
    output = output.replace(entry, fragment + entry)
    return output.replace(route, b"  if(url.pathname===SAVE_PATH)return await relaySave(request,url,env,options);\n" + route)


def template_values(descriptor, identity, profile="protected-web-v1"):
    """Exact template fields for one validated descriptor of one release profile."""
    onboarding.validate(descriptor, identity)
    if descriptor.get("release", {}).get("profile") != profile:
        raise onboarding.OnboardingError("Unsupported Identity Worker profile")
    audience = descriptor["identity"]["audience"]
    if len(audience) > 45:
        raise onboarding.OnboardingError("Identity audience exceeds Worker namespace budget")
    # Keep Tactical's existing wire names and login copy exactly. Other games
    # get deterministic independent namespaces, not configurable JS or HTML.
    tactical = descriptor["project"] == "tactical-shadowops"
    if tactical and (audience != "tactical" or descriptor["frontend"]["hostname"] !=
                     "staging.tactical.shadowops.dpdns.org"):
        raise onboarding.OnboardingError("Unexpected Tactical Worker identity")
    slug = audience.replace("-", "_")
    title = "Tactical" if tactical else audience.replace("-", " ").title()
    values = {
        "HOST": descriptor["frontend"]["hostname"],
        "COOKIE": "__Host-" + slug + "_staging",
        "BINDING": "SHADOWOPS_" + slug.upper() + "_SERVICE_CREDENTIAL",
        "AGENT": "ShadowOps-" + ("Tactical" if tactical else audience) + "-Edge/1.0",
        "API_PREFIX": "/api/" + audience + "/",
        "LOGIN_QUERY": "app=" + audience,
        "AUDIENCE_LITERAL": "'" + audience + "'",
        "ERROR_HEADER": "X-" + ("Tactical" if tactical else audience) + "-Identity-Error",
        "TITLE": title + " · ShadowOps ID",
        "LABEL": "TACTICAL SHADOWOPS" if tactical else title.upper(),
        "ACCESS_COPY": "acceso a " + title,
        "FOOTER": ("Una operación táctica protegida mediante ShadowOps ID." if tactical
                   else "Una aplicación protegida mediante ShadowOps ID."),
        "HOST_COMMENT": "exact Tactical host" if tactical else "exact application host",
    }
    return values


def render_template(values):
    text = TEMPLATE.read_text(encoding="utf-8")
    found = {key: 0 for key in values}
    for match in TOKEN.finditer(text):
        key = match.group(1)
        if key not in found:
            raise onboarding.OnboardingError("Unknown Worker template field")
        found[key] += 1
    if found != COUNTS:
        raise onboarding.OnboardingError("Unexpected Worker template contract")
    output = TOKEN.sub(lambda match: values[match.group(1)], text)
    if "__CFG_" in output:
        raise onboarding.OnboardingError("Unresolved Worker template field")
    return output.encode("utf-8")


def render_portal():
    """Compile the exact Infra-owned staging portal (no activation or deployment)."""
    output = render_template({
        "HOST": "staging.shadowops.dpdns.org",
        "COOKIE": "__Host-universe_portal_staging",
        "BINDING": "SHADOWOPS_UNIVERSE_PORTAL_SERVICE_CREDENTIAL",
        "AGENT": "ShadowOps-Universe-Portal-Edge/1.0",
        "API_PREFIX": "/api/universe-portal/",
        "LOGIN_QUERY": "app=universe-portal",
        "AUDIENCE_LITERAL": "'universe-portal'",
        "ERROR_HEADER": "X-Universe-Portal-Identity-Error",
        "TITLE": "ShadowOps Universe · ShadowOps ID",
        "LABEL": "SHADOWOPS UNIVERSE",
        "ACCESS_COPY": "acceso al catálogo",
        "FOOTER": "Una colección de mundos. Una cuenta ShadowOps ID.",
        "HOST_COMMENT": "exact staging portal host",
    })
    # Only the portal attests every served asset byte. Ask downstream HTTP
    # intermediaries not to rewrite these authenticated responses. Keep the
    # shared game template and guest responses exactly unchanged.
    old = b"next.headers.set(\'Cache-Control\',\'no-store\');return next;"
    new = b"next.headers.set(\'Cache-Control\',\'no-store, no-transform\');return next;"
    if output.count(old) != 1:
        raise onboarding.OnboardingError("Unexpected portal authenticated response contract")
    output = output.replace(old,new)
    # No SPA HTML fallback for a static portal resource. Keep every other
    # game rendering byte-for-byte unchanged.
    marker = b"  if(response.status>=500)throw new Denied(503,'edge_assets');\n"
    guard = b"""  // Pages may serve its SPA document for a missing hashed asset. Never
  // report HTML as a successful static resource; publish receipts can retry
  // the explicit temporary denial, still requiring exact candidate bytes.
  const staticResource=url.pathname==='/release.json'||url.pathname.startsWith('/assets/')||url.pathname.startsWith('/art/');
  const media=(response.headers.get('Content-Type')||'').split(';')[0].trim().toLowerCase();
  if(staticResource&&response.status===200&&(media==='text/html'||media==='application/xhtml+xml')){
   await response.body?.cancel();
   throw new Denied(503,'edge_asset_html_fallback');
  }
"""
    if output.count(marker) != 1:
        raise onboarding.OnboardingError("Unexpected portal static response contract")
    return output.replace(marker, marker + guard)


def render_registered(project, *, root=ROOT):
    """Compile only a validated catalog entry, without granting activation."""
    descriptor = onboarding.catalog(root).get(project)
    if descriptor is None:
        raise onboarding.OnboardingError("Unknown staging project")
    identity = onboarding.load_json(root / "config/identity/platform-contract.json")
    return render(descriptor, identity)


def main(argv):
    if len(argv) != 1:
        print("Usage: project_identity_worker.py REGISTERED_PROJECT", file=sys.stderr)
        return 2
    try:
        sys.stdout.buffer.write(render_portal() if argv[0] == "--portal" else render_registered(argv[0]))
        return 0
    except (OSError, ValueError):
        print("IDENTITY_WORKER_RENDER_BLOCKED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
