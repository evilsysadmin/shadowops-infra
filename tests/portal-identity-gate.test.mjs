import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('../',import.meta.url));
import {handle,authorize,ISSUER,HOST,AUDIENCE} from '../edge/portal-identity-gate.mjs';
const now=Math.floor(Date.now()/1000),base='https://'+HOST;
const PROOF='soc1_'+'Q'.repeat(43),COOKIE='__Host-universe_portal_staging';
const SUBJECT='123e4567-e89b-42d3-a456-426614174000';
const url=(path,init)=>new Request(base+path,init);
const env=(onAsset=()=>{})=>({SHADOWOPS_UNIVERSE_PORTAL_SERVICE_CREDENTIAL:PROOF,
 ASSETS:{fetch:async req=>{onAsset(req);return new Response('game',{status:200})}}});
async function signed(change={},freshChange={}){
 const keys=await crypto.subtle.generateKey({name:'Ed25519'},true,['sign','verify']);
 const jwk=await crypto.subtle.exportKey('jwk',keys.publicKey);
 const claims={iss:ISSUER,aud:AUDIENCE,sub:SUBJECT,sv:3,jti:'tactical-jti',
  iat:now-5,nbf:now-5,exp:now+75,...change};
 const encode=v=>Buffer.from(JSON.stringify(v)).toString('base64url');
 const message=encode({alg:'EdDSA',kid:'tactical-key'})+'.'+encode(claims);
 const signature=Buffer.from(await crypto.subtle.sign('Ed25519',keys.privateKey,
  new TextEncoder().encode(message))).toString('base64url');
 const jwt=message+'.'+signature;
 const fresh={issuer:ISSUER,audience:AUDIENCE,subject:claims.sub,session_version:claims.sv,
  token_jti:claims.jti,account_active:true,session_active:true,token_active:true,
  checked_at:now,...freshChange};
 const request=async(req,opts)=>{
  if(req===ISSUER+'/api/identity/jwks')
   return Response.json({keys:[{...jwk,kid:'tactical-key',use:'sig'}]});
  if(req===ISSUER+'/api/identity/freshness')
   return opts.headers.Authorization==='Bearer '+PROOF?
     Response.json(fresh):new Response('no',{status:401});
  throw Error('Unknown Identity origin');
 };
 return {
  jwt,options:{request,now,subtle:crypto.subtle},
  revoke(){ fresh.session_active=false; },
 };
}
test('Pages aliases, spoofed hosts, and guest portal assets never reach static assets',async()=>{
 let served=0;
 for(const name of ['https://shadowops.dpdns.org/', 'https://staging.universe-portal.shadowops.dpdns.org/', 'https://shadowops-universe-staging.pages.dev/',
                    'https://preview.shadowops-universe-staging.pages.dev/index.html',
                    'https://'+HOST+'.evil.test/']){
  assert.equal((await handle(new Request(name),env(()=>served++))).status,404);
 }
 for(const path of ['/','/index.html','/assets/game.js','/assets/game.css','/art/celestial-vault-abc.glb','/release.json']){
  const res=await handle(url(path),env(()=>served++));
  assert.equal(res.status,401,path);
  assert.equal(res.headers.get('Cache-Control'),'no-store');
 }
 assert.equal(served,0);
});
test('only 401 login/bootstrap is accessible to unauthenticated custom host',async()=>{
 const script=await (await handle(url('/_shadowops/session.js'),env())).text();
 assert.ok(script.includes('/api/universe-portal/session'));
 assert.ok(!script.includes(PROOF));
 const html=await (await handle(url('/'),env())).text();
 assert.ok(html.includes(ISSUER+'/login?app=universe-portal'));
 assert.ok(!html.includes('token='));
});
test('wrong-origin token exchange is rejected before any SSO authorization',async()=>{
 for(const origin of ['https://staging.football.shadowops.dpdns.org','http://'+HOST]){
  const res=await handle(url('/api/universe-portal/session',{method:'POST',
   headers:{Origin:origin,'Content-Type':'application/json'},body:'{"token":"a.b.c"}'}),env());
  assert.equal(res.status,403);
 }
});
test('Ed25519 Portal SSO requires live freshness; correct token gets HttpOnly cookie',async()=>{
 const f=await signed(),verified=await authorize(f.jwt,env(),f.options);
 assert.equal(verified.aud,'universe-portal');
 const session=await handle(url('/api/universe-portal/session',{method:'POST',headers:{
  Origin:base,'Content-Type':'application/json'},body:JSON.stringify({token:f.jwt})}),env(),f.options);
 assert.equal(session.status,200);
 const setCookie=session.headers.get('Set-Cookie');
 assert.ok(setCookie.includes(COOKIE+'=')&&setCookie.includes('Secure')&&setCookie.includes('HttpOnly'));
 let served=0;
 const app=await handle(url('/assets/game.js',{headers:{Cookie:COOKIE+'='+f.jwt}}),
  env(()=>served++),f.options);
 assert.equal(app.status,200);assert.equal(served,1);
});
test('wrong audience, expiry, future validity and missing proof are rejected',async()=>{
 for(const change of [{aud:'football'},{exp:now-1},{nbf:now+30}]){
  const f=await signed(change);
  await assert.rejects(()=>authorize(f.jwt,env(),f.options),e=>e.status===401);
 }
 const f=await signed();
 await assert.rejects(()=>authorize(f.jwt,{ASSETS:env().ASSETS},f.options),e=>e.status===503);
 const parts=f.jwt.split('.');
 parts[1]=Buffer.from('{"aud":"universe-portal"}').toString('base64url');
 await assert.rejects(()=>authorize(parts.join('.'),env(),f.options),e=>e.status===401);
});
test('revocation, wrong live audience, and Identity outages fail closed',async()=>{
 for(const x of [{account_active:false},{session_active:false},{token_active:false},
                 {audience:'football'},{checked_at:now-10}]){
  const f=await signed({},x);
  await assert.rejects(()=>authorize(f.jwt,env(),f.options),e=>e.status===401);
 }
 const f=await signed();
 await assert.rejects(()=>authorize(f.jwt,env(),{now,subtle:crypto.subtle,
  request:async()=>{throw Error('Identity unavailable')}}),e=>e.status===503);
});

test('signed-in release is protected end to end; logout and live revocation deny assets',async()=>{
 // The *real* Ed25519 JWT and edge Worker execute with deterministic mock
 // JWKS/freshness, not a bypass or a fabricated signed-in HTTP 200.
 const f=await signed();
 const release={
  schema:1, application:'universe-portal', environment:'staging',
  source_sha:'a'.repeat(40),
  authentication:{provider:'shadowops-id',audience:'universe-portal',required:true},
 };
 let assetsFetched=0;
 const appEnv={
  SHADOWOPS_UNIVERSE_PORTAL_SERVICE_CREDENTIAL:PROOF,
  ASSETS:{fetch:async(req)=>{
   assetsFetched++;
   assert.equal(new URL(req.url).pathname,'/release.json');
   return Response.json(release);
  }},
 };
 const guest=await handle(url('/release.json'),appEnv,f.options);
 assert.equal(guest.status,401);
 assert.equal(assetsFetched,0,'guest never reaches a protected manifest');

 const handshake=await handle(url('/api/universe-portal/session',{
  method:'POST',headers:{Origin:base,'Content-Type':'application/json'},
  body:JSON.stringify({token:f.jwt}),
 }),appEnv,f.options);
 assert.equal(handshake.status,200);
 const setCookie=handshake.headers.get('Set-Cookie');
 assert.match(setCookie,/^__Host-universe_portal_staging=/);
 assert.match(setCookie,/HttpOnly/);
 assert.match(setCookie,/Secure/);
 assert.match(setCookie,/SameSite=Lax/);
 const cookie=setCookie.split(';')[0];
 const granted=await handle(url('/release.json',{headers:{Cookie:cookie}}),appEnv,f.options);
 assert.equal(granted.status,200);
 assert.deepEqual(await granted.json(),release);
 assert.equal(granted.headers.get('Cache-Control'),'no-store, no-transform');
 assert.equal(assetsFetched,1);

 const status=await handle(url('/api/universe-portal/session',{headers:{Cookie:cookie}}),appEnv,f.options);
 assert.equal(status.status,200);
 assert.equal((await status.json()).identity,'universe-portal');

 // Identical signed JWT and cookie, but Identity freshness now revokes it.
 // The Worker may not serve a cached asset simply because JWT exp is future.
 f.revoke();
 const denied=await handle(url('/release.json',{headers:{Cookie:cookie}}),appEnv,f.options);
 assert.equal(denied.status,401);
 assert.equal(assetsFetched,1,'revoked sessions cannot read the release artifact');

 const logout=await handle(url('/api/universe-portal/logout',{
  method:'POST',headers:{Origin:base,Cookie:cookie},
 }),appEnv,f.options);
 assert.equal(logout.status,200);
 assert.match(logout.headers.get('Set-Cookie'),/Max-Age=0/);
 assert.match(logout.headers.get('Set-Cookie'),/HttpOnly/);
 const cleared=await handle(url('/release.json'),appEnv,f.options);
 assert.equal(cleared.status,401);
 assert.equal(assetsFetched,1,'logout clears browser cookie; no guest asset leak');
});


test('portal static paths refuse Pages HTML fallback but keep proper document navigation',async()=>{
 const f=await signed();
 const headers={Cookie:COOKIE+'='+f.jwt};
 for(const path of ['/assets/main-hash.js','/assets/main-hash.css','/art/world-hash.glb','/release.json']){
  for(const method of ['GET','HEAD']){
   let fetches=0;
   const appEnv={SHADOWOPS_UNIVERSE_PORTAL_SERVICE_CREDENTIAL:PROOF,
    ASSETS:{fetch:async()=>{fetches++;return new Response(method==='HEAD'?null:'<!doctype html><html>catalogue</html>',{status:200,headers:{'Content-Type':'text/html; charset=utf-8'}})}}};
   const guest=await handle(url(path,{method}),appEnv,f.options);
   assert.equal(guest.status,401);assert.equal(fetches,0);
   const result=await handle(url(path,{method,headers}),appEnv,f.options);
   assert.equal(result.status,503);assert.equal(fetches,1);
   assert.equal(result.headers.get('Cache-Control'),'no-store');
   assert.equal(result.headers.get('X-Universe-Portal-Identity-Error'),'edge_asset_html_fallback');
  }
 }
 const documentEnv={SHADOWOPS_UNIVERSE_PORTAL_SERVICE_CREDENTIAL:PROOF,
  ASSETS:{fetch:async()=>new Response('<html>catalogue</html>',{headers:{'Content-Type':'text/html'}})}};
 assert.equal((await handle(url('/',{headers}),documentEnv,f.options)).status,200);
 const assetEnv={SHADOWOPS_UNIVERSE_PORTAL_SERVICE_CREDENTIAL:PROOF,
  ASSETS:{fetch:async()=>new Response('export const loaded=1',{headers:{'Content-Type':'text/javascript'}})}};
 const asset=await handle(url('/assets/main-hash.js',{headers}),assetEnv,f.options);
 assert.equal(asset.status,200);assert.equal(await asset.text(),'export const loaded=1');
 assert.equal(asset.headers.get('Cache-Control'),'no-store, no-transform');
});


test('portal edge is the byte-exact reviewed template with separate fixed binding',()=>{
 const compiled=execFileSync('python3',['scripts/project_identity_worker.py','--portal'],{cwd:root});
 assert.deepEqual(compiled,readFileSync(new URL('../edge/portal-identity-gate.mjs',import.meta.url)));
 assert.equal(HOST,'staging.shadowops.dpdns.org');
 assert.equal(AUDIENCE,'universe-portal');
});
