"""Offline compiler for registered private-R2 staging Workers.

The Worker is the shared, reviewed protected-web Identity gate. Only its
delivery step changes: instead of Pages static assets it streams one pinned
release from the project's private R2 bucket. The release id, the exact file
names, content types and byte sizes are compiled into the Worker from a
validated candidate, so no binding, variable, query or header can select
another object.

Rendering or packaging does not provision a credential, bind a bucket,
activate an Identity audience, deploy or authorize publication.
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

import project_identity_worker as workers
import project_onboarding as onboarding
import project_private_r2 as private_r2
import project_private_r2_package as package
import project_player_release_notes as notes

BINDING = "PRIVATE_R2"
RELEASE = re.compile(r"[a-f0-9]{16}\Z")
WORKER = "_worker.js"
# Pinned Pages/Worker static assets are never part of this delivery.
ROUTES = {"version": 1, "include": ["/*"], "exclude": []}
CALLBACK = "?shadowops=central"
# Opt-in per project: files the player's browser may keep and reuse, only after
# asking again with a live session. Everything else stays no-store.
REVALIDATED = {"shadowops-black-protocol": ("index.wasm", "index.pck")}

ASSETS_BLOCK = b"""  let response;
  try{response=await env.ASSETS.fetch(request);}catch{throw new Denied(503,'edge_assets');}
  if(response.status>=500)throw new Denied(503,'edge_assets');
  const next=new Response(response.body,response);
  next.headers.set('Cache-Control','no-store');return next;
"""
HANDLE = b"export async function handle(request,env,options={}){\n"
# Awaited inside the gate's try: a broken release must become its 503, not escape it.
DELIVER = b"  return await privateAsset(url,request,env);\n"

DELIVERY = """// Private R2 delivery: exactly one compiled release, never Pages assets.
// Reached only after authorize() accepted this request's live session.
const RELEASE='__RELEASE__';
const SOURCE_SHA='__SOURCE_SHA__';
const FILES=Object.freeze(__FILES__);
// Content digests of the files a browser may keep, so an unchanged engine
// survives a new release.
const TAGS=Object.freeze(__TAGS__);
const GODOT_HEADERS={...headers,'Cache-Control':'private, no-store, max-age=0, no-transform',
 'X-Frame-Options':'DENY','Cross-Origin-Opener-Policy':'same-origin',
 'Cross-Origin-Embedder-Policy':'require-corp','Cross-Origin-Resource-Policy':'same-origin',
 'Content-Security-Policy':"default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; worker-src 'self' blob:; connect-src 'self' "+ISSUER+"; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; media-src 'self' blob:"};
// Stored privately, never used again without this gate saying so. A partial copy
// must not be resumed: ranges are refused.
const KEPT_HEADERS={'Cache-Control':'private, no-cache, max-age=0, no-transform','Accept-Ranges':'none'};
function holds(header,tag){return (header||'').split(',').some(v=>v.trim().replace(/^W\\//,'')===tag);}
async function privateAsset(url,request,env){
 const bucket=env.__BINDING__;
 // The release receipt is deliberately inside the live session gate.
 // It contains only the pinned public build identity, never an R2 key or proof.
 if(url.pathname==='/release.json'){
  if(url.search)return json({error:'not_found'},404);
  if(request.headers.has('Range'))return json({error:'range_not_supported'},416);
  if(!bucket||typeof bucket.head!=='function')throw new Denied(503,'edge_private_bucket');
  const receipt={build:SOURCE_SHA,release:RELEASE,environment:'staging',
   authentication:{provider:'shadowops-id',audience:AUDIENCE,required:true}};
  return new Response(request.method==='HEAD'?null:JSON.stringify(receipt),
   {status:200,headers:{...GODOT_HEADERS,'Content-Type':'application/json'}});
 }
 const file=url.pathname==='/'?'index.html':url.pathname.slice(1);
 if(!Object.hasOwn(FILES,file)||(url.search&&!(url.pathname==='/'&&url.search==='__CALLBACK__')))
  return json({error:'not_found'},404);
 // Every byte comes through a newly verified session: no partial transfers.
 if(request.headers.has('Range'))return json({error:'range_not_supported'},416);
 if(!bucket||typeof bucket.get!=='function'||typeof bucket.head!=='function')
  throw new Denied(503,'edge_private_bucket');
 const [type,size]=FILES[file];
 const tag=Object.hasOwn(TAGS,file)?TAGS[file]:null;
 const unchanged=tag!==null&&holds(request.headers.get('If-None-Match'),tag);
 const bodiless=request.method==='HEAD'||unchanged;
 let object;
 try{object=bodiless?await bucket.head('releases/'+RELEASE+'/'+file):await bucket.get('releases/'+RELEASE+'/'+file);}
 catch{throw new Denied(503,'edge_private_bucket');}
 // A missing or resized object is a broken release, never a user error.
 if(!object||object.size!==size)throw new Denied(503,'edge_private_release');
 if(!bodiless&&typeof object.body?.getReader!=='function')throw new Denied(503,'edge_private_release');
 const extra=file==='index.html'?{'X-ShadowOps-Release':RELEASE}:tag?{...KEPT_HEADERS,ETag:tag}:{};
 // R2 streams are length-bound by object metadata; set no synthetic length.
 return new Response(bodiless?null:object.body,
  {status:unchanged?304:200,headers:{...GODOT_HEADERS,'Content-Type':type,...extra}});
}
"""


# Only injected for the explicitly reviewed Tactics backend relay. The
# existing audience service proof signs a domain-separated origin request;
# the raw service proof never travels to the origin and no extra token is
# necessary. Backend must verify this receipt AND the original user JWT.
API_RELAY_MARKER = b"  if(!['GET','HEAD'].includes(request.method))throw new Denied(405);\n"
API_RELAY_DISPATCH = b"  if(tacticsRoute(url.pathname))return await privateTacticsAPI(url,request,env,options);\n"
TACTICS_RELAY = r"""const TACTICS_ORIGIN='__TACTICS_ORIGIN__';
const TACTICS_RUN_ROUTE=/^\/api\/tactics\/runs\/run-[a-f0-9]{64}\/(actions|bootstrap)$/;
function tacticsRoute(path){return path==='/api/tactics/runs'||TACTICS_RUN_ROUTE.test(path);}
const hexByte=bytes=>Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
async function tacticsOriginReceipt(secret,token,method,path,body,now){
 const enc=new TextEncoder(),subtle=crypto.subtle;
 const hash=async value=>hexByte(await subtle.digest('SHA-256',enc.encode(value)));
 const message=['shadowops:tactics:private-origin:v1',String(now),method,path,await hash(token),await hash(body)].join('\n');
 const key=await subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 return 'v1.'+now+'.'+hexByte(await subtle.sign('HMAC',key,enc.encode(message)));
}
async function privateTacticsAPI(url,request,env,options){
 const path=url.pathname;
 const method=request.method;
 if(url.search)throw new Denied(400,'edge_game_route');
 const expected=path.endsWith('/bootstrap')?'GET':'POST';
 if(method!==expected)throw new Denied(405,'edge_game_route');
 if(method==='POST'&&(request.headers.get('Origin')!=='https://'+HOST
    ||request.headers.get('Content-Type')!=='application/json'))throw new Denied(403,'edge_game_route');
 if(method==='GET'&&request.headers.has('Origin')&&request.headers.get('Origin')!=='https://'+HOST)
  throw new Denied(403,'edge_game_route');
 const token=cookie(request);
 await authorize(token,env,options);
 const body=method==='POST'?await limitedBody(request.body,4096,413):'';
 if(method==='POST'){
  let data;try{data=JSON.parse(body);}catch{throw new Denied(400,'edge_game_route');}
  if(!data||typeof data!=='object'||Array.isArray(data))throw new Denied(400,'edge_game_route');
 }
 const now=Math.floor(Date.now()/1000);
 const proof=await tacticsOriginReceipt(env.__TACTICS_BINDING__,token,method,path,body,now);
 // Reconstruct from the closed route and approved host; never forward client
 // Authorization, cookies, origin proof, Host, forwarding or redirect headers.
 let response;
 try{response=await (options.request||publicRequest)(TACTICS_ORIGIN+path,{
  method,redirect:'manual',signal:AbortSignal.timeout(10000),
  headers:{Authorization:'Bearer '+token,'X-ShadowOps-Tactics-Origin':proof,Accept:'application/json',
   ...(method==='POST'?{'Content-Type':'application/json'}:{})},
  ...(method==='POST'?{body}:{}),
 });}catch{throw new Denied(503,'edge_private_api');}
 // A missing/stale origin receipt is a service configuration failure,
 // not evidence that the user's Identity session expired.
 if(response.headers.get('X-ShadowOps-Tactics-Origin-Error')==='proof')
  throw new Denied(503,'edge_private_api');
 if(response.status===401)throw new Denied(401,'edge_private_api');
 if([400,403,404,405,409,413,422,429].includes(response.status))
  return json({error:'operation_rejected'},response.status,{'Cache-Control':'private, no-store, no-transform'});
 if(![200,201].includes(response.status)||!response.headers.get('Content-Type')?.toLowerCase().startsWith('application/json'))
  throw new Denied(503,'edge_private_api');
 let data;try{data=JSON.parse(await limitedBody(response.body,1048576,503));}
 catch{throw new Denied(503,'edge_private_api');}
 if(!data||typeof data!=='object'||Array.isArray(data))throw new Denied(503,'edge_private_api');
 return json(data,response.status,{'Cache-Control':'private, no-store, max-age=0, no-transform'});
}
"""


class WorkerError(ValueError):
    pass


def files_for(project, candidate, *, root=onboarding.ROOT):
    """Compile only from an exact, revalidated candidate of this project."""
    try:
        value = json.loads((Path(candidate) / "release.json").read_bytes())
        sha = value["sourceSha"]
        value = package.validate(project, candidate, sha, root=root)
    except (OSError, ValueError, KeyError, TypeError, package.PackageError):
        raise WorkerError("Validated private R2 candidate required") from None
    release = value["release"]
    files = value["files"]
    profile = value["profile"]
    minimum, maximum, max_file, _ = package.limits(profile)
    if not RELEASE.fullmatch(release) or not minimum <= len(files) <= maximum:
        raise WorkerError("Unexpected private R2 release")
    pinned = {}
    for name, item in sorted(files.items()):
        if (item["key"] != "releases/" + release + "/" + name
                or item["contentType"] != package.content_type(profile, name)
                or type(item["bytes"]) is not int or not 0 < item["bytes"] <= max_file):
            raise WorkerError("Unexpected private R2 release entry")
        pinned[name] = [item["contentType"], item["bytes"]]
    return value, release, pinned


def render(project, candidate, *, root=onboarding.ROOT):
    descriptor = onboarding.catalog(root).get(project)
    if descriptor is None or descriptor.get("release", {}).get("profile") not in private_r2.PROFILES:
        raise WorkerError("Unknown private R2 staging project")
    identity = onboarding.load_json(root / "config/identity/platform-contract.json")
    try:
        values = workers.template_values(descriptor, identity, descriptor.get("release", {}).get("profile"))
        output = workers.render_template(values)
    except onboarding.OnboardingError:
        raise WorkerError("Identity Worker template blocked") from None
    value, release, pinned = files_for(project, candidate, root=root)
    if value["hostname"] != descriptor["frontend"]["hostname"]:
        raise WorkerError("Candidate host differs from the descriptor")
    if output.count(ASSETS_BLOCK) != 1 or output.count(HANDLE) != 1 or b"env.ASSETS" not in output:
        raise WorkerError("Unexpected Identity Worker delivery contract")
    # Preserve the Godot Worker byte-for-byte; Vite needs neither WASM eval
    # nor inline scripts, nor blob workers. Asset list remains compiled exact.
    template = DELIVERY
    if value["profile"] == private_r2.VITE_PROFILE:
        template = (template.replace("GODOT_HEADERS", "VITE_HEADERS")
                    .replace("script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'", "script-src 'self'")
                    .replace("worker-src 'self' blob:", "worker-src 'self'")
                    .replace("style-src 'self' 'unsafe-inline'", "style-src 'self'"))
    if notes.PATH in value["files"]:
        item = value["files"][notes.PATH]
        # Only the optional exact digest and length are visible; no storage key.
        receipt = json.dumps({notes.PATH: {"sha256": item["sha256"], "bytes": item["bytes"]}},
                             sort_keys=True, separators=(",", ":"))
        marker = "authentication:{provider:'shadowops-id',audience:AUDIENCE,required:true}};"
        if template.count(marker) != 1:
            raise WorkerError("Unexpected release receipt contract")
        template = template.replace(marker, marker[:-2] + ",files:" + receipt + "};")
    tags = {name: '"' + value["files"][name]["sha256"] + '"'
            for name in REVALIDATED.get(project, ()) if name in pinned}
    delivery = (template.replace("__RELEASE__", release)
                .replace("__TAGS__", json.dumps(tags, sort_keys=True, separators=(",", ":")))
                .replace("__SOURCE_SHA__", value["sourceSha"])
                .replace("__FILES__", json.dumps(pinned, sort_keys=True, separators=(",", ":")))
                .replace("__CALLBACK__", CALLBACK)
                .replace("__BINDING__", BINDING)).encode("utf-8")
    output = output.replace(ASSETS_BLOCK, DELIVER)
    relay = (descriptor.get("backend") or {}).get("relay")
    if relay is not None:
        if output.count(API_RELAY_MARKER) != 1:
            raise WorkerError("Unexpected private API relay contract")
        relay_code = (TACTICS_RELAY.replace("__TACTICS_ORIGIN__", relay["origin"])
                      .replace("__TACTICS_BINDING__", values["BINDING"])).encode("utf-8")
        output = output.replace(API_RELAY_MARKER, API_RELAY_DISPATCH + API_RELAY_MARKER)
        delivery += relay_code
    output = output.replace(HANDLE, delivery + HANDLE)
    if b"env.ASSETS" in output or b"__" + b"CFG_" in output or b"__RELEASE__" in output or b"__SOURCE_SHA__" in output:
        raise WorkerError("Unresolved private R2 Worker contract")
    return release, output


def package_worker(project, candidate, destination, *, root=onboarding.ROOT):
    """Write a Worker-only Pages directory: never any game runtime byte."""
    release, output = render(project, candidate, root=root)
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        raise WorkerError("Worker package destination must not exist")
    staging = destination.with_name(destination.name + ".partial")
    if staging.exists() or staging.is_symlink():
        raise WorkerError("Worker package staging path must not exist")
    staging.mkdir(parents=True)
    (staging / WORKER).write_bytes(output)
    (staging / "_routes.json").write_bytes((json.dumps(ROUTES, sort_keys=True) + "\n").encode())
    os.replace(staging, destination)
    return {"project": project, "release": release, "binding": BINDING,
            "credentialBinding": "SHADOWOPS_" + onboarding.catalog(root)[project]["identity"][
                "audience"].upper().replace("-", "_") + "_SERVICE_CREDENTIAL",
            "files": sorted(p.name for p in destination.iterdir()),
            "deployAuthorized": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("project")
    parser.add_argument("operation", choices=("render", "package"))
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--out")
    args = parser.parse_args(argv)
    try:
        if args.operation == "render":
            if args.out:
                raise WorkerError("render writes to stdout")
            sys.stdout.buffer.write(render(args.project, args.candidate)[1])
        else:
            if not args.out:
                raise WorkerError("package requires --out")
            print("PRIVATE_R2_WORKER_PACKAGE " + json.dumps(
                package_worker(args.project, args.candidate, args.out), sort_keys=True))
        return 0
    except (OSError, ValueError) as exc:
        reason = str(exc) if isinstance(exc, WorkerError) else "I/O failure"
        print("PRIVATE_R2_WORKER_BLOCKED " + reason, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
