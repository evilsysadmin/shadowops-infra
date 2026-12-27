import {runInNewContext} from 'node:vm';
import {SESSION_SCRIPT} from '../workers/pawn-action-staging/browser-auth.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
import protectedWorker from '../workers/pawn-action-staging/private-delivery.mjs';
import lockedWorker from '../workers/pawn-action-staging/edge.mjs';
import {COOKIE,ISSUER,AUDIENCE} from '../workers/pawn-action-staging/identity-gate.mjs';

const HOST='https://staging.pawnaction.shadowops.dpdns.org';
const RELEASE='a1b2c3d4e5f60718';
const FILES=['index.html','index.js','index.wasm','index.pck','index.png',
 'index.icon.png','index.apple-touch-icon.png','index.audio.worklet.js',
 'index.audio.position.worklet.js'];
const encoded=v=>Buffer.from(JSON.stringify(v)).toString('base64url');
async function fixture(){
 const pair=await webcrypto.subtle.generateKey({name:'Ed25519'},true,['sign','verify']);
 const jwk={...await webcrypto.subtle.exportKey('jwk',pair.publicKey),kid:'test-key',alg:'EdDSA',use:'sig'};
 const now=Math.floor(Date.now()/1000);
 const claims={iss:ISSUER,aud:AUDIENCE,sub:'11111111-1111-4111-8111-111111111111',
  iat:now,nbf:now,exp:now+120,sv:1,jti:Buffer.alloc(16,7).toString('base64url')};
 const proof='soc1_'+Buffer.alloc(32,8).toString('base64url');
 const hits=[],objects=new Map();
 for(const file of FILES)objects.set('pawn-action/releases/'+RELEASE+'/'+file,
  Buffer.from('private:'+file));
 let active=true,identityCalls=0;
 const bucket={
  async get(key){hits.push(['get',key]);const b=objects.get(key);
   return b?{size:b.length,body:new Response(b).body}:null;},
  async head(key){hits.push(['head',key]);const b=objects.get(key);
   return b?{size:b.length}:null;},
 };
 async function sign(changes={}){
  const message=encoded({alg:'EdDSA',typ:'JWT',kid:jwk.kid})+'.'+encoded({...claims,...changes});
  return message+'.'+Buffer.from(await webcrypto.subtle.sign('Ed25519',pair.privateKey,
   Buffer.from(message))).toString('base64url');
 }
 async function idp(url,init){
  identityCalls++;assert.equal(init.redirect,'manual');
  if(url===ISSUER+'/api/identity/jwks')return Response.json({keys:[jwk]});
  if(url===ISSUER+'/api/identity/freshness'){
   assert.equal(init.headers.Authorization,'Bearer '+proof);
   const body=JSON.parse(init.body);
   if(!active)return new Response('',{status:401});
   return Response.json({issuer:ISSUER,audience:AUDIENCE,subject:body.subject,
    session_version:body.session_version,token_jti:body.token_jti,checked_at:now,
    account_active:true,session_active:true,token_active:true});
  }
  throw Error('Unexpected Identity endpoint');
 }
 return {sign,proof,claims,now,idp,bucket,hits,objects,
  revoke(){active=false;},calls(){return identityCalls;}};
}
const env=f=>({SHADOWOPS_PAWN_ACTION_SERVICE_CREDENTIAL:f.proof,
 PAWN_ACTION_PRIVATE_RELEASE:RELEASE,PAWN_ACTION_PRIVATE_R2:f.bucket});
const options=f=>({request:f.idp,subtle:webcrypto.subtle,now:f.now});
const fetchPrivate=(r,e,o)=>protectedWorker.fetch(r,e,o);
const req=(url,cookie=null,method='GET',extra={})=>new Request(url,{
 method,headers:{...(cookie?{Cookie:COOKIE+'='+cookie}:{}),...extra}});
test('every one of nine Godot files requires live authentication and streams only private R2 objects',async()=>{
 const f=await fixture(),token=await f.sign();
 for(const file of FILES){
  const path=HOST+'/'+file;
  const no=await fetchPrivate(req(path),env(f),options(f));
  assert.equal(no.status,401);assert.equal(no.headers.get('Content-Length'),null);
  assert.equal(f.hits.length,FILES.indexOf(file));
  const yes=await fetchPrivate(req(path,token),env(f),options(f));
  assert.equal(yes.status,200,file);
  assert.equal(await yes.text(),'private:'+file);
  assert.equal(yes.headers.get('Cache-Control'),'private, no-store, max-age=0, no-transform');
  assert.equal(yes.headers.get('Cross-Origin-Embedder-Policy'),'require-corp');
  assert.equal(yes.headers.get('Cross-Origin-Resource-Policy'),'same-origin');
  assert.equal(yes.headers.get('Access-Control-Allow-Origin'),null);
  const csp=yes.headers.get('Content-Security-Policy');
  // Assert the complete policy, not URL substrings. Extra sources or
  // directives (including script-src-elem overrides) must fail this contract.
  assert.equal(csp, [
   "default-src 'self'",
   "object-src 'none'",
   "base-uri 'none'",
   "frame-ancestors 'none'",
   "script-src 'self' blob: 'unsafe-inline' 'wasm-unsafe-eval'",
   "connect-src 'self' https://assets.chess-studio.shadowops.dpdns.org"+(file==='index.html'?' https://id-staging.shadowops.dpdns.org':''),
   "worker-src 'self' blob:",
   "img-src 'self' data: blob:",
   "style-src 'self' 'unsafe-inline'",
  ].join('; '));
  assert.deepEqual(f.hits.at(-1),['get','pawn-action/releases/'+RELEASE+'/'+file]);
 }
 const home=await fetchPrivate(req(HOST+'/',token),env(f),options(f));
 assert.equal(await home.text(),'private:index.html');
 const head=await fetchPrivate(req(HOST+'/index.wasm',token,'HEAD'),env(f),options(f));
 assert.equal(head.status,200);assert.equal(await head.text(),'');
 assert.deepEqual(f.hits.at(-1),['head','pawn-action/releases/'+RELEASE+'/index.wasm']);
 assert.equal(f.calls(),22,'every protected GET and HEAD rechecks JWKS and freshness');
});
test('preview aliases, public asset origin, unknown files, pointers and traversal cannot read R2',async()=>{
 const f=await fixture(),token=await f.sign();
 for(const target of [
  'https://pawn-action-staging.pages.dev/index.wasm',
  'https://assets.chess-studio.shadowops.dpdns.org/pawn-action/releases/'+RELEASE+'/index.wasm',
  'http://staging.pawnaction.shadowops.dpdns.org/index.wasm',
  HOST+'/index.wasm?token='+token,
  HOST+'/pawn-action/current.json',
  HOST+'/pawn-slug-godot/current.json',
  HOST+'/release.json', HOST+'/_worker.js',HOST+'/index.wasm/extra',
  HOST+'/index.wasm%2f..',HOST+'/index.js.map',HOST+'/favicon.ico',
  HOST+'/admin',HOST+'/index.js?preview=1'
 ]){
  const res=await fetchPrivate(req(target,token),env(f),options(f));
  assert.equal(res.status,404,target);
 }
 assert.equal(f.hits.length,0);assert.equal(f.calls(),0);
});
test('no private binding or release ID: deny even with signed, live session',async()=>{
 const f=await fixture(),token=await f.sign();
 for(const wrong of [{}, {PAWN_ACTION_PRIVATE_R2:f.bucket},
  {PAWN_ACTION_PRIVATE_R2:f.bucket,PAWN_ACTION_PRIVATE_RELEASE:'latest'},
  {PAWN_ACTION_PRIVATE_R2:f.bucket,PAWN_ACTION_PRIVATE_RELEASE:'pawn-slug-godot'},
  {PAWN_ACTION_PRIVATE_R2:{get(){}},PAWN_ACTION_PRIVATE_RELEASE:RELEASE}]){
  const res=await fetchPrivate(req(HOST+'/index.wasm',token),
   {SHADOWOPS_PAWN_ACTION_SERVICE_CREDENTIAL:f.proof,...wrong},options(f));
  assert.equal(res.status,503);
 }
 assert.equal(f.hits.length,0);
});
test('revoked session, missing cookie, wrong audience and upstream outage never fetch private assets',async()=>{
 const f=await fixture(),token=await f.sign();
 const no=await fetchPrivate(req(HOST+'/index.wasm'),env(f),options(f));
 assert.equal(no.status,401);
 const wrong=await fetchPrivate(req(HOST+'/index.wasm',await f.sign({aud:'football'})),env(f),options(f));
 assert.equal(wrong.status,401);
 f.revoke();
 const rev=await fetchPrivate(req(HOST+'/index.wasm',token),env(f),options(f));
 assert.equal(rev.status,401);
 const down=await fetchPrivate(req(HOST+'/index.wasm',token),env(f),
  {...options(f),request:async()=>{throw Error('secret remote details');}});
 assert.equal(down.status,503);
 assert.equal(f.hits.length,0);
});
test('GET and HEAD never skip auth, write requests, range requests and R2 errors fail closed',async()=>{
 const f=await fixture(),token=await f.sign();
 const deny=await fetchPrivate(req(HOST+'/index.wasm',token,'PUT'),env(f),options(f));
 assert.equal(deny.status,405);
 const range=await fetchPrivate(req(HOST+'/index.wasm',token,'GET',{Range:'bytes=0-512'}),env(f),options(f));
 assert.equal(range.status,416);assert.equal(f.hits.length,0);
 const absent=await fetchPrivate(req(HOST+'/index.wasm',token),
  {...env(f),PAWN_ACTION_PRIVATE_R2:{get:async()=>null,head:async()=>null}},options(f));
 assert.equal(absent.status,404);
 const broken=await fetchPrivate(req(HOST+'/index.wasm',token),
  {...env(f),PAWN_ACTION_PRIVATE_R2:{get:async()=>{throw Error('R2 private transport');},head:async()=>null}},options(f));
 assert.equal(broken.status,503);
 assert.doesNotMatch(await broken.text(),/transport|R2 private/i);
});
test('session exchange followed by private GET succeeds; unauthenticated holding shell remains closed',async()=>{
 const f=await fixture(),token=await f.sign();
 const exchange=new Request(HOST+'/api/pawn-action/session',{method:'POST',
  headers:{Origin:HOST,'Content-Type':'application/json'},body:JSON.stringify({token})});
 const r=await fetchPrivate(exchange,env(f),options(f));
 assert.equal(r.status,200);
 const cookie=r.headers.get('Set-Cookie');
 assert.match(cookie,/; Secure; HttpOnly; SameSite=Lax;/);
 const game=await fetchPrivate(req(HOST+'/index.pck',cookie.slice(COOKIE.length+1).split(';')[0]),env(f),options(f));
 assert.equal(game.status,200);assert.equal(await game.text(),'private:index.pck');
 const legacy=lockedWorker.fetch(req(HOST+'/index.pck',token),env(f));
 assert.equal(legacy.status,503);
 assert.deepEqual(await legacy.json(),{error:'staging_locked'});
});

test('release identity belongs only to successful authenticated document GET and HEAD',async()=>{
 const f=await fixture(),token=await f.sign();
 for(const path of ['/', '/index.html']){
  for(const method of ['GET','HEAD']){
   const yes=await fetchPrivate(req(HOST+path,token,method),env(f),options(f));
   assert.equal(yes.status,200);
   assert.equal(yes.headers.get('X-Pawn-Action-Release'),RELEASE);
   assert.equal(yes.headers.get('Server-Timing'),'pawn-release;desc="'+RELEASE+'"');
   const no=await fetchPrivate(req(HOST+path,null,method),env(f),options(f));
   assert.equal(no.status,401);
   assert.equal(no.headers.get('X-Pawn-Action-Release'),null);
   assert.equal(no.headers.get('Server-Timing'),null);
  }
 }
 const asset=await fetchPrivate(req(HOST+'/index.pck',token),env(f),options(f));
 assert.equal(asset.headers.get('X-Pawn-Action-Release'),null);
 const other='1111111111111111';
 f.objects.set('pawn-action/releases/'+other+'/index.html',Buffer.from('next release'));
 const next=await fetchPrivate(req(HOST+'/',token,'HEAD'),
  {...env(f),PAWN_ACTION_PRIVATE_RELEASE:other},options(f));
 assert.equal(next.headers.get('X-Pawn-Action-Release'),other);
 f.revoke();
 const revoked=await fetchPrivate(req(HOST+'/',token,'HEAD'),env(f),options(f));
 assert.equal(revoked.status,401);
 assert.equal(revoked.headers.get('X-Pawn-Action-Release'),null);
});

test('browser session exchange can renew a running game without navigating', async()=>{
 const requests=[], window={};
 const fetch=async(url,init)=>{
  requests.push({url,credentials:init.credentials,redirect:init.redirect});
  return requests.length===1?{ok:true,json:async()=>({token:'synthetic-fixture'})}:{ok:true};
 };
 runInNewContext(SESSION_SCRIPT,{window,document:{querySelector:()=>null},location:{replace(){assert.fail('never navigate the game');}},fetch,AbortSignal});
 assert.equal(requests.length,0);
 assert.equal(await window.__pawnActionRefreshSession(),'ready');
 assert.deepEqual(requests,[
  {url:'https://id-staging.shadowops.dpdns.org/api/identity/token',credentials:'include',redirect:'error'},
  {url:'/api/pawn-action/session',credentials:'same-origin',redirect:'error'},
 ]);
});
test('central sign-in requirement stops before the host exchange', async()=>{
 const window={}, requests=[];
 runInNewContext(SESSION_SCRIPT,{window,document:{querySelector:()=>null},fetch:async(url)=>{requests.push(url);return {ok:false,status:401};},AbortSignal});
 assert.equal(await window.__pawnActionRefreshSession(),'sign-in');
 assert.equal(requests.length,1);
});

test('refresh helper has a separate route; it contains no session or release data',async()=>{
 const res=await fetchPrivate(new Request(HOST+'/_shadowops/session-refresh.js'),{});
 assert.equal(res.status,200);
 assert.match(res.headers.get('Cache-Control'),/no-store/);
 assert.equal(res.headers.get('X-Pawn-Action-Release'),null);
 assert.match(await res.text(),/__pawnActionRefreshSession/);
});

test('only exact crouch art keys are served from the separate binding after live auth', async()=>{
 const f=await fixture(),token=await f.sign();
 const key='matthias/crouch-walk-v6/pistol.png';
 const path=HOST+'/art/'+key;
 const hits=[], bytes=new Uint8Array(103104);
 const bucket={
  async get(k){hits.push(['get',k]);return {size:bytes.length,body:new Response(bytes).body};},
  async head(k){hits.push(['head',k]);return {size:bytes.length};}
 };
 const e={...env(f),PAWN_ACTION_ART_R2:bucket};
 assert.equal((await fetchPrivate(req(path),e,options(f))).status,401);
 assert.equal((await fetchPrivate(req(path,token,'PUT'),e,options(f))).status,405);
 assert.equal((await fetchPrivate(req(path,token,'GET',{Range:'bytes=0-10'}),e,options(f))).status,416);
 assert.equal((await fetchPrivate(req(path+'?x=1',token),e,options(f))).status,404);
 assert.equal((await fetchPrivate(req(HOST+'/art/'+key.replace('pistol.png','unknown.png'),token),e,options(f))).status,404);
 assert.equal((await fetchPrivate(req(path.replace(HOST,'https://pawn-action-staging.pages.dev'),token),e,options(f))).status,404);
 assert.equal((await fetchPrivate(req(HOST+'/art/matthias/crouch-walk-v6/pistol/7c85504172956e1b6e5f4b1686c8b06f0acbdc089a0296166b2f121a3a9a2fcb.png',token),e,options(f))).status,404);
 assert.equal((await fetchPrivate(req(HOST+'/art/matthias/pistol_diagonal_v2.webp',token),e,options(f))).status,404);
 assert.equal(hits.length,0);
 const yes=await fetchPrivate(req(path,token),e,options(f));
 assert.equal(yes.status,200);assert.equal(yes.headers.get('Content-Type'),'image/png');
 assert.equal(yes.headers.get('Cache-Control'),'private, no-store, max-age=0, no-transform');
 assert.equal((await yes.arrayBuffer()).byteLength,bytes.length);
 assert.equal((await fetchPrivate(req(path,token,'HEAD'),e,options(f))).status,200);
 assert.deepEqual(hits,[['get',key],['head',key]]);
 assert.equal(f.hits.length,0,'never read executable bucket for art');
 const missing=await fetchPrivate(req(path,token),env(f),options(f));
 assert.equal(missing.status,503);
 const wrong=await fetchPrivate(req(path,token),{...e,PAWN_ACTION_ART_R2:{get:async()=>({size:1,body:new Response('x').body}),head:async()=>null}},options(f));
 assert.equal(wrong.status,503);
 f.revoke();
 assert.equal((await fetchPrivate(req(path,token),e,options(f))).status,401);
 assert.equal(hits.length,2);
});

for (const [name,size] of [['pistol_vertical_v1.webp',485482],['pistol_vertical_v2.webp',487510],['pistol_diagonal_v1.webp',509542]]) {
test('only the exact '+name+' art key is served from the separate binding after live auth', async()=>{
 const f=await fixture(),token=await f.sign();
 const key='matthias/'+name;
 const path=HOST+'/art/'+key;
 const hits=[], bytes=new Uint8Array(size);
 const bucket={
  async get(k){hits.push(['get',k]);return {size:bytes.length,body:new Response(bytes).body};},
  async head(k){hits.push(['head',k]);return {size:bytes.length};}
 };
 const e={...env(f),PAWN_ACTION_ART_R2:bucket};
 assert.equal((await fetchPrivate(req(path),e,options(f))).status,401);
 assert.equal((await fetchPrivate(req(path,token,'PUT'),e,options(f))).status,405);
 assert.equal((await fetchPrivate(req(path,token,'GET',{Range:'bytes=0-10'}),e,options(f))).status,416);
 assert.equal((await fetchPrivate(req(path+'?x=1',token),e,options(f))).status,404);
 assert.equal((await fetchPrivate(req(HOST+'/art/'+key.replace('pistol','machinegun'),token),e,options(f))).status,404);
 assert.equal((await fetchPrivate(req(path.replace(HOST,'https://pawn-action-staging.pages.dev'),token),e,options(f))).status,404);
 assert.equal((await fetchPrivate(req(HOST+'/art/matthias/vertical-pistol-v1/pistol/7c85504172956e1b6e5f4b1686c8b06f0acbdc089a0296166b2f121a3a9a2fcb.png',token),e,options(f))).status,404);
 assert.equal((await fetchPrivate(req(HOST+'/art/matthias/vertical-pistol-v1/pistol.png',token),e,options(f))).status,404);
 assert.equal((await fetchPrivate(req(HOST+'/art/matthias/pistol_vertical_v3.webp',token),e,options(f))).status,404);
 assert.equal((await fetchPrivate(req(HOST+'/art/matthias/pistol_vertical_v1.png',token),e,options(f))).status,404);
 assert.equal((await fetchPrivate(req(HOST+'/art/matthias/pistol_diagonal_v2.webp',token),e,options(f))).status,404);
 assert.equal(hits.length,0);
 const yes=await fetchPrivate(req(path,token),e,options(f));
 assert.equal(yes.status,200);assert.equal(yes.headers.get('Content-Type'),'image/webp');
 assert.equal(yes.headers.get('Cache-Control'),'private, no-store, max-age=0, no-transform');
 assert.equal((await yes.arrayBuffer()).byteLength,bytes.length);
 const head=await fetchPrivate(req(path,token,'HEAD'),e,options(f));
 assert.equal(head.status,200);assert.equal(head.headers.get('Content-Type'),'image/webp');
 assert.deepEqual(hits,[['get',key],['head',key]]);
 assert.equal(f.hits.length,0,'never read executable bucket for art');
 const missing=await fetchPrivate(req(path,token),env(f),options(f));
 assert.equal(missing.status,503);
 const wrong=await fetchPrivate(req(path,token),{...e,PAWN_ACTION_ART_R2:{get:async()=>({size:1,body:new Response('x').body}),head:async()=>null}},options(f));
 assert.equal(wrong.status,503);
 f.revoke();
 assert.equal((await fetchPrivate(req(path,token),e,options(f))).status,401);
 assert.equal(hits.length,2);
});
}


test('presence forwards only exact signed identity claims and a bounded phase',async()=>{
 const f=await fixture(),token=await f.sign();
 let observations=0;
 const opt={...options(f),request:async(url,init)=>{
  if(url===ISSUER+'/api/identity/presence'){
   observations++;
   assert.equal(init.redirect,'manual');
   assert.equal(init.headers.Authorization,'Bearer '+f.proof);
   assert.deepEqual(JSON.parse(init.body),{subject:f.claims.sub,session_version:f.claims.sv,token_jti:f.claims.jti,phase:'playing'});
   return new Response(null,{status:204});
  }
  return f.idp(url,init);
 }};
 const request=(body,cookie=token,headers={})=>new Request(HOST+'/api/pawn-action/presence',{
  method:'POST',headers:{Origin:HOST,'Content-Type':'application/json',...(cookie?{Cookie:COOKIE+'='+cookie}:{}),...headers},body
 });
 for(const invalid of [
  request('{"phase":"playing","subject":"admin"}'),request('{"phase":"playing","game":"tactical"}'),
  request('{"phase":"playing","timestamp":123}'),request('{"phase":"private-route"}'),
  request('{"phase":"'+ 'a'.repeat(200)+'"}'),request('{"phase":"playing"}',token,{Origin:'https://staging.football.shadowops.dpdns.org'}),
  request('{"phase":"playing"}',token,{'Sec-Fetch-Site':'same-site'}),request('{"phase":"playing"}',token,{Authorization:'Bearer fake'})
 ]){
  assert.ok([400,403].includes((await fetchPrivate(invalid,env(f),opt)).status));
 }
 assert.equal(observations,0);assert.equal(f.calls(),0);
 assert.equal((await fetchPrivate(request('{"phase":"playing"}',null),env(f),opt)).status,401);
 assert.equal((await fetchPrivate(request('{"phase":"playing"}',await f.sign({aud:'football'})),env(f),opt)).status,401);
 assert.equal(observations,0);assert.equal(f.calls(),0);
 const accepted=await fetchPrivate(request('{"phase":"playing"}'),env(f),opt);
 assert.equal(accepted.status,204);assert.equal(await accepted.text(),'');
 assert.equal(accepted.headers.get('Set-Cookie'),null);
 assert.equal(accepted.headers.get('Access-Control-Allow-Origin'),null);
 assert.equal(observations,1);assert.equal(f.calls(),1,'one JWKS call, live check inside ingress');
 assert.deepEqual(f.hits,[]);
 const revoked=await fetchPrivate(request('{"phase":"playing"}'),env(f),{...opt,request:async(url,init)=>url.endsWith('/presence')?new Response(null,{status:401}):f.idp(url,init)});
 assert.equal(revoked.status,401);assert.equal(revoked.headers.get('Set-Cookie'),null);
 const redirect=await fetchPrivate(request('{"phase":"playing"}'),env(f),{...opt,request:async(url,init)=>url.endsWith('/presence')?new Response(null,{status:302,headers:{Location:'https://other.invalid'}}):f.idp(url,init)});
 assert.equal(redirect.status,503);
 const alias=await fetchPrivate(new Request('https://pawn-action-staging.pages.dev/api/pawn-action/presence',{method:'POST',headers:{Origin:HOST,'Content-Type':'application/json'},body:'{"phase":"playing"}'}),env(f),opt);
 assert.equal(alias.status,404);
});

test('optional notes are pinned to the exact compiled release and require fresh authorization',async()=>{
 const {execFileSync}=await import('node:child_process');
 const {mkdtempSync,readFileSync,rmSync}=await import('node:fs');
 const {tmpdir}=await import('node:os');
 const {join,resolve}=await import('node:path');
 const {fileURLToPath,pathToFileURL}=await import('node:url');
 const {createHash}=await import('node:crypto');
 const root=resolve(fileURLToPath(new URL('..',import.meta.url)));
 const dir=mkdtempSync(join(tmpdir(),'pawn-notes-'));
 try{
  const revision=execFileSync('python3',['-c',`import sys,json,zipfile
sys.path[:0]=["scripts","tests"]
from pathlib import Path
import test_pawn_action_web_package as t
import pawn_action_web_package as p
import pawn_action_protected_pages as w
root=Path(sys.argv[1]);archive=root/"source.zip";archive.write_bytes(t.archive_bytes())
with zipfile.ZipFile(archive,"a") as out:
 out.writestr("release-notes.json",json.dumps({"schema":1,"source_sha":t.SHA,"entries":[{"id":"menu","kind":"fix","text":"Mejora del menú."}]}))
candidate=root/"candidate";value=p.prepare(archive,t.digest(archive.read_bytes()),t.SHA,1,2,candidate)
w.package(root/"edge",candidate,t.SHA)
print(value["release"])`,dir],{cwd:root}).toString().trim();
  const worker=(await import(pathToFileURL(join(dir,'edge','_worker.js','private-delivery.mjs')))).default;
  const bytes=readFileSync(join(dir,'candidate','runtime','release-notes.json'));
  const f=await fixture(),token=await f.sign();
  const config={...env(f),PAWN_ACTION_PRIVATE_RELEASE:revision};
  const key='pawn-action/releases/'+revision+'/release-notes.json';
  f.objects.set(key,bytes);
  const target=HOST+'/release-notes.json';
  assert.equal((await protectedWorker.fetch(req(target,token),env(f),options(f))).status,404);
  assert.equal((await worker.fetch(req(target),config,options(f))).status,401);
  assert.equal((await worker.fetch(req(target+'?v=1',token),config,options(f))).status,404);
  assert.equal((await worker.fetch(req('https://pawn-action-staging.pages.dev/release-notes.json',token),config,options(f))).status,404);
  assert.equal((await worker.fetch(req(target,token,'GET',{Range:'bytes=0-4'}),config,options(f))).status,416);
  assert.equal((await worker.fetch(req(target,token),env(f),options(f))).status,503);
  assert.deepEqual(f.hits,[]);
  const yes=await worker.fetch(req(target,token),config,options(f));
  assert.equal(yes.status,200);
  assert.equal(yes.headers.get('X-Pawn-Action-Release'),revision);
  assert.equal(yes.headers.get('X-ShadowOps-Source-Sha'),'a'.repeat(40));
  assert.equal(yes.headers.get('X-ShadowOps-Notes-Sha256'),createHash('sha256').update(bytes).digest('hex'));
  assert.equal(yes.headers.get('X-ShadowOps-Notes-Bytes'),String(bytes.length));
  assert.deepEqual(Buffer.from(await yes.arrayBuffer()),bytes);
  assert.equal(yes.headers.get('cache-control'),'private, no-store, max-age=0, no-transform');
  f.objects.set(key,Buffer.from('x'));
  assert.equal((await worker.fetch(req(target,token),config,options(f))).status,503);
  f.revoke();
  assert.equal((await worker.fetch(req(target,token),config,options(f))).status,401);
 }finally{rmSync(dir,{recursive:true,force:true});}
});
