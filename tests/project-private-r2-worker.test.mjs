// Offline behaviour of the compiled private-r2-godot-v1 Worker: synthetic
// candidate, fake Identity issuer and in-memory R2. No network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {webcrypto,createHash} from 'node:crypto';

const root=resolve(fileURLToPath(new URL('..',import.meta.url)));
const dir=mkdtempSync(join(tmpdir(),'private-r2-worker-'));
process.on('exit',()=>rmSync(dir,{recursive:true,force:true}));
const release=execFileSync('python3',['-c',`import sys
sys.path[:0]=["scripts","tests"]
from pathlib import Path
import test_project_private_r2_worker as fixture
import project_private_r2_worker as worker
path,value=fixture.candidate(Path(sys.argv[1]))
worker.package_worker(fixture.PROJECT,path,Path(sys.argv[1])/"edge")
print(value["release"])`,dir],{cwd:root}).toString().trim();
const runtime=name=>readFileSync(join(dir,'candidate','runtime',name));
const gate=await import('file://'+join(dir,'edge','_worker.js'));
const HOST='https://staging.blackprotocol.shadowops.dpdns.org';
const COOKIE='__Host-blackprotocol_staging';
const proof='soc1_'+'Q'.repeat(43);
const pair=await webcrypto.subtle.generateKey({name:'Ed25519'},true,['sign','verify']);
const jwk={...await webcrypto.subtle.exportKey('jwk',pair.publicKey),kid:'fixture',use:'sig'};
const subject='123e4567-e89b-42d3-a456-426614174000';
const encode=v=>Buffer.from(JSON.stringify(v)).toString('base64url');
async function token(aud='blackprotocol'){
 const now=Math.floor(Date.now()/1000);
 const message=encode({alg:'EdDSA',typ:'JWT',kid:'fixture'})+'.'+encode({iss:gate.ISSUER,aud,sub:subject,sv:1,jti:'fixture',iat:now-1,nbf:now-1,exp:now+60});
 return message+'.'+Buffer.from(await webcrypto.subtle.sign('Ed25519',pair.privateKey,new TextEncoder().encode(message))).toString('base64url');
}
let live=true;
const options={request:async(url,init)=>{
 if(url===gate.ISSUER+'/api/identity/jwks')return Response.json({keys:[jwk]});
 assert.equal(url,gate.ISSUER+'/api/identity/freshness');
 assert.equal(init.headers.Authorization,'Bearer '+proof);
 if(!live)return new Response('',{status:401});
 const p=JSON.parse(init.body);
 return Response.json({issuer:gate.ISSUER,audience:'blackprotocol',subject:p.subject,session_version:p.session_version,
  token_jti:p.token_jti,account_active:true,session_active:true,token_active:true,checked_at:Math.floor(Date.now()/1000)});
}};
function bucket(overrides={}){
 const reads=[];
 return {reads,
  async head(key){reads.push('HEAD '+key);return object(key,false);},
  async get(key){reads.push('GET '+key);return object(key,true);},
 };
 function object(key,body){
  if(Object.hasOwn(overrides,key))return overrides[key];
  const m=/^releases\/([a-f0-9]{16})\/(index\.[a-z.]+)$/.exec(key);
  if(!m||m[1]!==release)return null;
  try{const data=runtime(m[2]);return {size:data.length,body:body?new Blob([data]).stream():undefined};}catch{return null;}
 }
}
const env=(r2=bucket())=>({SHADOWOPS_BLACKPROTOCOL_SERVICE_CREDENTIAL:proof,PRIVATE_R2:r2});
const signed=async(path,init={},aud)=>new Request(HOST+path,{...init,headers:{...(init.headers||{}),Cookie:COOKIE+'='+await token(aud)}});

test('signed-out visitors get only the login page and never touch the bucket',async()=>{
 const r2=bucket();
 const home=await gate.handle(new Request(HOST+'/'),env(r2),options);
 assert.equal(home.status,401);
 assert.match(await home.text(),/login\?app=blackprotocol/);
 const callback=await gate.handle(new Request(HOST+'/?shadowops=central'),env(r2),options);
 assert.equal(callback.status,401);
 for(const path of ['/index.wasm','/index.pck','/index.html','/release.json']){
  const denied=await gate.handle(new Request(HOST+path),env(r2),options);
  assert.ok([401].includes(denied.status),path);
  assert.doesNotMatch(await denied.text(),/asm|GDPC|godot/);
 }
 assert.deepEqual(r2.reads,[]);
 assert.equal((await gate.handle(new Request('https://blackprotocol-staging.pages.dev/'),env(r2),options)).status,404);
});

test('a live session streams exactly the pinned release with Godot isolation headers',async()=>{
 const r2=bucket();
 const wasm=await gate.handle(await signed('/index.wasm'),env(r2),options);
 assert.equal(wasm.status,200);
 assert.equal(wasm.headers.get('Content-Type'),'application/wasm');
 assert.equal(wasm.headers.get('Cross-Origin-Embedder-Policy'),'require-corp');
 assert.equal(wasm.headers.get('Cross-Origin-Opener-Policy'),'same-origin');
 assert.equal(wasm.headers.get('Cache-Control'),'private, no-cache, max-age=0, no-transform');
 assert.match(wasm.headers.get('Content-Security-Policy'),/'wasm-unsafe-eval'/);
 assert.deepEqual(Buffer.from(await wasm.arrayBuffer()),runtime('index.wasm'));
 const home=await gate.handle(await signed('/?shadowops=central'),env(r2),options);
 assert.equal(home.status,200);
 assert.equal(home.headers.get('X-ShadowOps-Release'),release);
 assert.deepEqual(Buffer.from(await home.arrayBuffer()),runtime('index.html'));
 const head=await gate.handle(await signed('/index.pck',{method:'HEAD'}),env(r2),options);
 assert.equal(head.status,200);assert.equal(head.body,null);
 assert.deepEqual(r2.reads,['GET releases/'+release+'/index.wasm','GET releases/'+release+'/index.html',
  'HEAD releases/'+release+'/index.pck']);
});

test('authenticated release receipt matches the compiled build, no R2 read or alias access',async()=>{
 const r2=bucket();
 const receipt=await gate.handle(await signed('/release.json'),env(r2),options);
 assert.equal(receipt.status,200);
 assert.match(receipt.headers.get('Cache-Control'),/no-store/);
 assert.equal(receipt.headers.get('Content-Type'),'application/json');
 assert.deepEqual(await receipt.json(),{build:'e'.repeat(40),release,environment:'staging',
  authentication:{provider:'shadowops-id',audience:'blackprotocol',required:true}});
 const head=await gate.handle(await signed('/release.json',{method:'HEAD'}),env(r2),options);
 assert.equal(head.status,200);assert.equal(head.body,null);
 assert.equal((await gate.handle(await signed('/release.json',{},'tactical'),env(r2),options)).status,401);
 assert.equal((await gate.handle(new Request('https://blackprotocol-staging.pages.dev/release.json'),env(r2),options)).status,404);
 live=false;
 try{assert.equal((await gate.handle(await signed('/release.json'),env(r2),options)).status,401);}
 finally{live=true;}
 assert.equal((await gate.handle(await signed('/release.json',{headers:{Range:'bytes=0-3'}}),env(r2),options)).status,416);
 assert.deepEqual(r2.reads,[]);
});
test('optional notes are available only with live session and exact receipt; legacy has no notes route',async()=>{
 const ndir=join(dir,'notes');
 const nrelease=execFileSync('python3',['-c',`import sys,json
sys.path[:0]=["scripts","tests"]
from pathlib import Path
import test_project_private_r2_worker as t
import project_private_r2_worker as w
root=Path(sys.argv[1]);root.mkdir()
data=json.dumps({"schema":1,"source_sha":t.SHA,"entries":[{"id":"menu","kind":"fix","text":"Mejora del menú."}]}).encode()
path,value=t.candidate(root,{**t.EXPORT,"release-notes.json":data})
w.package_worker(t.PROJECT,path,root/"edge")
print(value["release"])`,ndir],{cwd:root}).toString().trim();
 const next=await import('file://'+join(ndir,'edge','_worker.js'));
 const data=readFileSync(join(ndir,'candidate','runtime','release-notes.json'));
 const key='releases/'+nrelease+'/release-notes.json';
 const reads=[];
 const r2={
  reads,
  async head(k){reads.push('HEAD '+k);return k===key?{size:data.length}:null;},
  async get(k){reads.push('GET '+k);return k===key?{size:data.length,body:new Blob([data]).stream()}:null;},
 };
 const configuration=env(r2);
 assert.equal((await next.handle(new Request(HOST+'/release-notes.json'),configuration,options)).status,401);
 assert.equal((await next.handle(await signed('/release-notes.json',{},'tactical'),configuration,options)).status,401);
 live=false;
 try{assert.equal((await next.handle(await signed('/release-notes.json'),configuration,options)).status,401);}
 finally{live=true;}
 assert.equal((await next.handle(await signed('/release-notes.json?v=1'),configuration,options)).status,404);
 assert.equal((await next.handle(await signed('/release-notes.json',{headers:{Range:'bytes=0-4'}}),configuration,options)).status,416);
 assert.deepEqual(reads,[]);
 const receipt=await (await next.handle(await signed('/release.json'),configuration,options)).json();
 assert.deepEqual(receipt.files,{'release-notes.json':{bytes:data.length,sha256:createHash('sha256').update(data).digest('hex')}});
 assert.deepEqual(reads,[]);
 const notes=await next.handle(await signed('/release-notes.json'),configuration,options);
 assert.equal(notes.status,200);assert.match(notes.headers.get('Cache-Control'),/no-store/);
 assert.equal(notes.headers.get('Content-Type'),'application/json; charset=utf-8');
 assert.deepEqual(Buffer.from(await notes.arrayBuffer()),data);
 assert.deepEqual(reads,['GET '+key]);
 const old=bucket();
 assert.equal((await gate.handle(await signed('/release-notes.json'),env(old),options)).status,404);
 assert.deepEqual(old.reads,[]);
});

test('no path, query, range, audience or revoked session reaches another object',async()=>{
 const r2=bucket();
 for(const path of ['/release.json?version=1','/runtime/index.wasm','/index.wasm?v=2','/?shadowops=other',
  '/index.html?shadowops=central','/releases/'+release+'/index.wasm','/index.icon.png'])
  assert.equal((await gate.handle(await signed(path),env(r2),options)).status,404,path);
 assert.equal((await gate.handle(await signed('/index.wasm',{headers:{Range:'bytes=0-3'}}),env(r2),options)).status,416);
 assert.equal((await gate.handle(await signed('/index.wasm',{},'tactical'),env(r2),options)).status,401);
 assert.equal((await gate.handle(await signed('/index.wasm',{method:'POST'}),env(r2),options)).status,403);
 live=false;
 try{assert.equal((await gate.handle(await signed('/index.wasm'),env(r2),options)).status,401);}
 finally{live=true;}
 assert.deepEqual(r2.reads,[]);
});

test('a broken release or missing binding fails closed as unavailable',async()=>{
 const key='releases/'+release+'/index.wasm';
 const resized=bucket({[key]:{size:1,body:new Blob(['x']).stream()}});
 const bad=await gate.handle(await signed('/index.wasm'),env(resized),options);
 assert.equal(bad.status,503);
 assert.equal(bad.headers.get('X-blackprotocol-Identity-Error'),'edge_private_release');
 const missing=await gate.handle(await signed('/index.wasm'),env(bucket({[key]:null})),options);
 assert.equal(missing.status,503);
 const unbound=await gate.handle(await signed('/index.wasm'),{SHADOWOPS_BLACKPROTOCOL_SERVICE_CREDENTIAL:proof},options);
 assert.equal(unbound.status,503);
 assert.equal(unbound.headers.get('X-blackprotocol-Identity-Error'),'edge_private_bucket');
 const home=await gate.handle(await signed('/'),{SHADOWOPS_BLACKPROTOCOL_SERVICE_CREDENTIAL:proof},options);
 assert.equal(home.status,503);
 assert.match(await home.text(),/temporalmente no disponible/);
 const noProof=await gate.handle(await signed('/index.wasm'),{PRIVATE_R2:bucket()},options);
 assert.equal(noProof.status,503);
});

test('same compiled gate streams only pinned Vite nested assets with strict CSP; no public fallback',async()=>{
 const vdir=join(dir,'vite');
 const vrelease=execFileSync('python3',['-c',`import sys,json
sys.path[:0]=["scripts","tests"]
from pathlib import Path
import shutil
import test_project_private_r2_package as fixture
import project_private_r2_package as package
import project_private_r2_worker as worker
suite=fixture.VitePackageTests()
suite.setUp()
target=Path(sys.argv[1])
target.mkdir()
try:
 descriptor=suite.root/"config/projects/tactics-of-matthias.json"
 item=json.loads(descriptor.read_text())
 # This test exercises the explicit no-relay variant; the next test
 # separately exercises the reviewed live API relay.
 item["backend"].pop("relay",None)
 descriptor.write_text(json.dumps(item))
 path,digest=suite.archive(suite.files)
 value=package.prepare("tactics-of-matthias",path,fixture.SHA,suite.vite_receipt(digest),target/"candidate",root=suite.root)
 worker.package_worker("tactics-of-matthias",target/"candidate",target/"edge",root=suite.root)
 print(value["release"])
finally: suite.tearDown()`,vdir],{cwd:root}).toString().trim();
 const vite=await import('file://'+join(vdir,'edge','_worker.js'));
 const host='https://staging.tactics.shadowops.dpdns.org',cookie='__Host-tactics_staging';
 const reads=[];
 const names=['index.html','assets/index-C392E1Y7.js','assets/index-DNx2NkvY.css'];
 let fresh=true;
 const object=(key,body)=>{
  reads.push(key);
  const name=names.find(n=>key==='releases/'+vrelease+'/'+n);
  if(!name)return null;
  const bytes=readFileSync(join(vdir,'candidate','runtime',name));
  return {size:bytes.length,body:body?new Blob([bytes]).stream():undefined};
 };
 const env={SHADOWOPS_TACTICS_SERVICE_CREDENTIAL:proof,PRIVATE_R2:{async head(key){return object(key,false);},
  async get(key){return object(key,true);}}};
 const opts={request:async(url,init)=>{
  if(url===vite.ISSUER+'/api/identity/jwks')return Response.json({keys:[jwk]});
  assert.equal(url,vite.ISSUER+'/api/identity/freshness');
  assert.equal(init.headers.Authorization,'Bearer '+proof);
  if(!fresh)return new Response('',{status:401});
  const p=JSON.parse(init.body);
  return Response.json({issuer:vite.ISSUER,audience:'tactics',subject:p.subject,session_version:p.session_version,
   token_jti:p.token_jti,account_active:true,session_active:true,token_active:true,checked_at:Math.floor(Date.now()/1000)});
 }};
 const asset='/assets/index-C392E1Y7.js';
 for(const path of ['/','/release.json',asset,'/assets/index-DNx2NkvY.css'])
  assert.equal((await vite.handle(new Request(host+path),env,opts)).status,401);
 assert.deepEqual(reads,[]);
 const signedRequest=async(path,audience='tactics',method='GET')=>new Request(host+path,
  {method,headers:{Cookie:cookie+'='+await token(audience)}});
 const ok=await vite.handle(await signedRequest(asset),env,opts);
 assert.equal(ok.status,200);
 assert.equal(ok.headers.get('Content-Type'),'text/javascript; charset=utf-8');
 assert.match(ok.headers.get('Content-Security-Policy'),/script-src 'self'; worker-src 'self';/);
 assert.doesNotMatch(ok.headers.get('Content-Security-Policy'),/wasm-unsafe-eval|unsafe-inline/);
 assert.deepEqual(Buffer.from(await ok.arrayBuffer()),readFileSync(join(vdir,'candidate','runtime',asset.slice(1))));
 assert.equal((await vite.handle(await signedRequest('/assets/index-DNx2NkvY.css','tactics','HEAD'),env,opts)).status,200);
 const previousReads=reads.length;
 for(const path of ['/assets/other-abcdefgh.js','/index.wasm','/assets/index-C392E1Y7.js?other=1','/api/tactics/runs'])
  assert.equal((await vite.handle(await signedRequest(path),env,opts)).status,404);
 assert.equal((await vite.handle(await signedRequest(asset,'blackprotocol'),env,opts)).status,401);
 assert.equal((await vite.handle(new Request('https://tactics-staging.pages.dev'+asset),env,opts)).status,404);
 fresh=false;
 assert.equal((await vite.handle(await signedRequest(asset),env,opts)).status,401);
 assert.equal(reads.length,previousReads);
});

test('reviewed Tactics API relay demands live cookie, signs exact request, never proxies arbitrary origins',async()=>{
 const vdir=join(dir,'tactics-relay');
 execFileSync('python3',['-c',`import sys,json
sys.path[:0]=["scripts","tests"]
from pathlib import Path
import test_project_private_r2_package as fixture
import project_private_r2_package as package
import project_private_r2_worker as worker
suite=fixture.VitePackageTests()
suite.setUp()
target=Path(sys.argv[1]);target.mkdir()
try:
 descriptor=suite.root/"config/projects/tactics-of-matthias.json"
 item=json.loads(descriptor.read_text())
 item["backend"]["relay"]={"profile":"tactics-runs-v1","origin":"https://tactics-api-staging.shadowops.dpdns.org"}
 descriptor.write_text(json.dumps(item))
 path,digest=suite.archive(suite.files)
 package.prepare("tactics-of-matthias",path,fixture.SHA,suite.vite_receipt(digest),target/"candidate",root=suite.root)
 worker.package_worker("tactics-of-matthias",target/"candidate",target/"edge",root=suite.root)
finally:suite.tearDown()`,vdir],{cwd:root});
 const {createHash,createHmac}=await import('node:crypto');
 const relay=await import('file://'+join(vdir,'edge','_worker.js'));
 const host='https://staging.tactics.shadowops.dpdns.org',origin='https://tactics-api-staging.shadowops.dpdns.org';
 const cookieName='__Host-tactics_staging',signed=await token('tactics');
 const id='run-'+'b'.repeat(64),create='/api/tactics/runs',action=create+'/'+id+'/actions',bootstrap=create+'/'+id+'/bootstrap';
 const bytes=val=>createHash('sha256').update(val).digest('hex');
 const forwarded=[];
 let status=201, originError=false;
 const env={SHADOWOPS_TACTICS_SERVICE_CREDENTIAL:proof};
 const opts={request:async(url,init)=>{
  if(url===relay.ISSUER+'/api/identity/jwks')return Response.json({keys:[jwk]});
  if(url===relay.ISSUER+'/api/identity/freshness'){
   const p=JSON.parse(init.body);
   return Response.json({issuer:relay.ISSUER,audience:'tactics',subject:p.subject,session_version:p.session_version,
    token_jti:p.token_jti,account_active:true,session_active:true,token_active:true,checked_at:Math.floor(Date.now()/1000)});
  }
  assert.ok([origin+create,origin+action,origin+bootstrap].includes(url));
  assert.equal(init.redirect,'manual');
  assert.equal(init.headers.Authorization,'Bearer '+signed);
  assert.equal(init.headers.Cookie,undefined);
  assert.equal(init.headers['X-Forwarded-Host'],undefined);
  assert.equal(init.headers.Origin,undefined);
  const [,ts,mac]=init.headers['X-ShadowOps-Tactics-Origin'].split('.');
  const expected=createHmac('sha256',proof).update(['shadowops:tactics:private-origin:v1',ts,init.method,
    new URL(url).pathname,bytes(signed),bytes(init.body||'')].join('\n')).digest('hex');
  assert.equal(mac,expected);
  assert.ok(Math.abs(Number(ts)-Math.floor(Date.now()/1000))<10);
  assert.ok(!JSON.stringify(init.headers).includes(proof));
  forwarded.push([url,init.method,init.body]);
  return Response.json({runId:id,worldVersion:1}, {status,headers:{'Set-Cookie':'bad=1','Location':'https://else.invalid/',...(originError?{'X-ShadowOps-Tactics-Origin-Error':'proof'}:{})}});
 }};
 const request=(path,method='POST',data='{}',originValue=host,cookie=signed)=>new Request(host+path,{
  method,headers:{...(cookie?{Cookie:cookieName+'='+cookie}:{}),Origin:originValue,
   'Content-Type':'application/json',Authorization:'Bearer not-trusted',
   'X-ShadowOps-Tactics-Origin':'forged','X-Forwarded-Host':'bad.invalid'},
  ...(method==='POST'?{body:data}:{})});
 assert.equal((await relay.handle(request(create,'POST','{}',host,null),env,opts)).status,401);
 assert.equal((await relay.handle(request(create,'POST','{}','https://foreign.invalid'),env,opts)).status,403);
 assert.equal((await relay.handle(request(create+'?target=evil'),env,opts)).status,400);
 assert.equal((await relay.handle(request(create,'GET'),env,opts)).status,405);
 assert.equal((await relay.handle(request(action,'POST','x'.repeat(4100)),env,opts)).status,413);
 assert.equal((await relay.handle(request(action,'POST','not-json'),env,opts)).status,400);
 assert.equal(forwarded.length,0);
 const accepted=await relay.handle(request(create,'POST','{"requestId":"0123456789abcdef0123456789abcdef"}'),env,opts);
 assert.equal(accepted.status,201);
 assert.equal(accepted.headers.get('Set-Cookie'),null);
 assert.equal(accepted.headers.get('Location'),null);
 assert.deepEqual(await accepted.json(),{runId:id,worldVersion:1});
 status=200;
 assert.equal((await relay.handle(request(bootstrap,'GET'),env,opts)).status,200);
 status=409;
 assert.equal((await relay.handle(request(action),env,opts)).status,409);
 status=302;
 assert.equal((await relay.handle(request(action),env,opts)).status,503);
 status=403;originError=true;
 assert.equal((await relay.handle(request(action),env,opts)).status,503);
 assert.equal(forwarded.length,5);
 assert.equal((await relay.handle(request('/api/tactics/admin'),env,opts)).status,405);
 assert.equal(forwarded.length,5);
});

test('a kept engine or package is reused only after the gate says so',async()=>{
 for(const file of ['index.wasm','index.pck']){
  const r2=bucket(),path='/'+file;
  const first=await gate.handle(await signed(path),env(r2),options);
  const tag='"'+createHash('sha256').update(runtime(file)).digest('hex')+'"';
  assert.equal(first.status,200);
  assert.equal(first.headers.get('ETag'),tag);
  assert.equal(first.headers.get('Accept-Ranges'),'none');
  await first.arrayBuffer();
  for(const held of [tag,'W/'+tag,'"old", '+tag]){
   const again=await gate.handle(await signed(path,{headers:{'If-None-Match':held}}),env(r2),options);
   assert.equal(again.status,304,held);assert.equal(again.body,null);
   assert.equal(again.headers.get('ETag'),tag);
   assert.equal(again.headers.get('Cache-Control'),'private, no-cache, max-age=0, no-transform');
   assert.equal(again.headers.get('Cross-Origin-Embedder-Policy'),'require-corp');
  }
  const stale=await gate.handle(await signed(path,{headers:{'If-None-Match':'"old"'}}),env(r2),options);
  assert.equal(stale.status,200);
  assert.deepEqual(Buffer.from(await stale.arrayBuffer()),runtime(file));
  // Revalidating never reads the object body.
  assert.deepEqual(r2.reads.map(read=>read.split(' ')[0]),['GET','HEAD','HEAD','HEAD','GET']);
  // A copy on disk is worth nothing without a live session.
  const anonymous=await gate.handle(new Request(HOST+path,{headers:{'If-None-Match':tag}}),env(r2),options);
  assert.equal(anonymous.status,401);
  live=false;
  try{
   const revoked=await gate.handle(await signed(path,{headers:{'If-None-Match':tag}}),env(r2),options);
   assert.equal(revoked.status,401);assert.match(revoked.headers.get('Cache-Control'),/no-store/);
  }finally{live=true;}
  assert.equal(r2.reads.length,5);
 }
});

test('the page, loader and receipt are still never stored',async()=>{
 for(const path of ['/?shadowops=central','/index.html','/index.js','/release.json']){
  const answer=await gate.handle(await signed(path,{headers:{'If-None-Match':'"anything"'}}),env(),options);
  assert.equal(answer.status,200,path);
  assert.match(answer.headers.get('Cache-Control'),/no-store/,path);
  assert.equal(answer.headers.get('ETag'),null,path);
  await answer.arrayBuffer();
 }
});
