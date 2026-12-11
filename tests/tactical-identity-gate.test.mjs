import test from 'node:test';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {handle,authorize,ISSUER,HOST,AUDIENCE} from '../edge/tactical-identity-gate.mjs';
const now=Math.floor(Date.now()/1000),base='https://'+HOST;
const PROOF='soc1_'+'Q'.repeat(43),COOKIE='__Host-tactical_staging';
const SUBJECT='123e4567-e89b-42d3-a456-426614174000';
const url=(path,init)=>new Request(base+path,init);
const env=(onAsset=()=>{})=>({SHADOWOPS_TACTICAL_SERVICE_CREDENTIAL:PROOF,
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
test('Pages aliases, spoofed hosts, and guest app files never reach static assets',async()=>{
 let served=0;
 for(const name of ['https://tactical-staging.pages.dev/',
                    'https://preview.tactical-staging.pages.dev/index.html',
                    'https://'+HOST+'.evil.test/']){
  assert.equal((await handle(new Request(name),env(()=>served++))).status,404);
 }
 for(const path of ['/','/index.html','/assets/game.js','/assets/game.css','/release.json']){
  const res=await handle(url(path),env(()=>served++));
  assert.equal(res.status,401,path);
  assert.equal(res.headers.get('Cache-Control'),'no-store');
 }
 assert.equal(served,0);
});
test('only 401 login/bootstrap is accessible to unauthenticated custom host',async()=>{
 const script=await (await handle(url('/_shadowops/session.js'),env())).text();
 assert.ok(script.includes('/api/tactical/session'));
 assert.ok(!script.includes(PROOF));
 const html=await (await handle(url('/'),env())).text();
 assert.ok(html.includes(ISSUER+'/login?app=tactical'));
 assert.ok(!html.includes('token='));
});
test('wrong-origin token exchange is rejected before any SSO authorization',async()=>{
 for(const origin of ['https://staging.football.shadowops.dpdns.org','http://'+HOST]){
  const res=await handle(url('/api/tactical/session',{method:'POST',
   headers:{Origin:origin,'Content-Type':'application/json'},body:'{"token":"a.b.c"}'}),env());
  assert.equal(res.status,403);
 }
});
test('Ed25519 Tactical SSO requires live freshness; correct token gets HttpOnly cookie',async()=>{
 const f=await signed(),verified=await authorize(f.jwt,env(),f.options);
 assert.equal(verified.aud,'tactical');
 const session=await handle(url('/api/tactical/session',{method:'POST',headers:{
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
 parts[1]=Buffer.from('{"aud":"tactical"}').toString('base64url');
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
  schema:1, application:'tactical-shadowops', environment:'staging',
  source_sha:'a'.repeat(40),
  authentication:{provider:'shadowops-id',audience:'tactical',required:true},
 };
 let assetsFetched=0;
 const appEnv={
  SHADOWOPS_TACTICAL_SERVICE_CREDENTIAL:PROOF,
  ASSETS:{fetch:async(req)=>{
   assetsFetched++;
   assert.equal(new URL(req.url).pathname,'/release.json');
   return Response.json(release);
  }},
 };
 const guest=await handle(url('/release.json'),appEnv,f.options);
 assert.equal(guest.status,401);
 assert.equal(assetsFetched,0,'guest never reaches a protected manifest');

 const handshake=await handle(url('/api/tactical/session',{
  method:'POST',headers:{Origin:base,'Content-Type':'application/json'},
  body:JSON.stringify({token:f.jwt}),
 }),appEnv,f.options);
 assert.equal(handshake.status,200);
 const setCookie=handshake.headers.get('Set-Cookie');
 assert.match(setCookie,/^__Host-tactical_staging=/);
 assert.match(setCookie,/HttpOnly/);
 assert.match(setCookie,/Secure/);
 assert.match(setCookie,/SameSite=Lax/);
 const cookie=setCookie.split(';')[0];
 const granted=await handle(url('/release.json',{headers:{Cookie:cookie}}),appEnv,f.options);
 assert.equal(granted.status,200);
 assert.deepEqual(await granted.json(),release);
 assert.equal(granted.headers.get('Cache-Control'),'no-store');
 assert.equal(assetsFetched,1);

 const status=await handle(url('/api/tactical/session',{headers:{Cookie:cookie}}),appEnv,f.options);
 assert.equal(status.status,200);
 assert.equal((await status.json()).identity,'tactical');

 // Identical signed JWT and cookie, but Identity freshness now revokes it.
 // The Worker may not serve a cached asset simply because JWT exp is future.
 f.revoke();
 const denied=await handle(url('/release.json',{headers:{Cookie:cookie}}),appEnv,f.options);
 assert.equal(denied.status,401);
 assert.equal(assetsFetched,1,'revoked sessions cannot read the release artifact');

 const logout=await handle(url('/api/tactical/logout',{
  method:'POST',headers:{Origin:base,Cookie:cookie},
 }),appEnv,f.options);
 assert.equal(logout.status,200);
 assert.match(logout.headers.get('Set-Cookie'),/Max-Age=0/);
 assert.match(logout.headers.get('Set-Cookie'),/HttpOnly/);
 const cleared=await handle(url('/release.json'),appEnv,f.options);
 assert.equal(cleared.status,401);
 assert.equal(assetsFetched,1,'logout clears browser cookie; no guest asset leak');
});

test('same authenticated cookie survives synthetic release replacement and transient dependency outages',async()=>{
 const f=await signed(),cookie=COOKIE+'='+f.jwt;
 let revision='a'.repeat(40),served=0,brokenAssets=false;
 const deployed=()=>({...env(),ASSETS:{fetch:async()=>{
  served++;
  if(brokenAssets)throw Error('private asset diagnostic');
  return Response.json({source_sha:revision});
 }}});
 const read=path=>url(path,{headers:{Cookie:cookie}});
 const old=await handle(read('/release.json'),deployed(),f.options);
 assert.equal((await old.json()).source_sha,revision);
 const request=f.options.request;
 for(const [path,stage] of [['jwks','identity_keys'],['freshness','identity_freshness']]){
  for(const failure of ['http','network','json','null','oversized']){
   const options={...f.options,request:async(u,init)=>{
    if(!u.endsWith('/'+path))return request(u,init);
    if(failure==='http')return new Response('private provider text',{status:503});
    if(failure==='network')throw Error('private network text');
    if(failure==='json')return new Response('<html>maintenance</html>');
    if(failure==='null')return Response.json(null);
    return new Response('x'.repeat(32769));
   }};
   const before=served;
   const res=await handle(read('/api/tactical/session'),deployed(),options);
   assert.equal(res.status,503,path+' '+failure);
   assert.equal(res.headers.get('X-Tactical-Identity-Error'),stage);
   assert.equal(res.headers.get('Set-Cookie'),null);
   assert.deepEqual(await res.json(),{error:'access_unavailable'});
   const blocked=await handle(read('/release.json'),deployed(),options);
   assert.equal(blocked.status,503);
   assert.equal(served,before);
  }
 }
 brokenAssets=true;
 const missing=await handle(read('/release.json'),deployed(),f.options);
 assert.equal(missing.status,503);
 assert.equal(missing.headers.get('X-Tactical-Identity-Error'),'edge_assets');
 brokenAssets=false;
 revision='b'.repeat(40);
 const recovered=await handle(read('/api/tactical/session'),deployed(),f.options);
 assert.equal(recovered.status,200);
 assert.equal((await recovered.json()).subject,SUBJECT);
 const current=await handle(read('/release.json'),deployed(),f.options);
 assert.equal((await current.json()).source_sha,revision);
 f.revoke();
 assert.equal((await handle(read('/api/tactical/session'),deployed(),f.options)).status,401);
 assert.equal((await handle(url('/release.json'),deployed(),f.options)).status,401);
});


test('public JWKS 401 is retryable without granting access; freshness 401 remains denial',async()=>{
 const f=await signed(),cookie=COOKIE+'='+f.jwt;
 let served=0,broken='jwks';
 const request=f.options.request;
 const options={...f.options,request:async(u,init)=>{
  if(u.endsWith('/'+broken))return new Response('private upstream denial',{status:401});
  return request(u,init);
 }};
 const read=path=>handle(url(path,{headers:{Cookie:cookie}}),env(()=>served++),options);
 for(const path of ['/api/tactical/session','/release.json','/assets/game.js']){
  const res=await read(path);
  assert.equal(res.status,503,path);
  assert.equal(res.headers.get('X-Tactical-Identity-Error'),'identity_keys');
  assert.equal(res.headers.get('Set-Cookie'),null);
  assert.deepEqual(await res.json(),{error:'access_unavailable'});
 }
 assert.equal((await read('/')).status,503);
 assert.equal(served,0);
 broken='freshness';
 assert.equal((await read('/api/tactical/session')).status,401);
 assert.equal((await read('/release.json')).status,401);
 assert.equal(served,0);
 broken='';
 const recovered=await read('/api/tactical/session');
 assert.equal(recovered.status,200);
 assert.equal((await recovered.json()).subject,SUBJECT);
 assert.equal((await read('/release.json')).status,200);
 assert.equal(served,1);
});

test('bootstrap renews and reloads the same operation only after cookie confirmation',async()=>{
 const script=await (await handle(url('/_shadowops/session.js'),env())).text();
 for(const verified of [200,401,503]){
  const calls=[],status={textContent:''};
  const location={href:base+'/?scenario=industrial&difficulty=scarce-resources#briefing',reload(){calls.push('reload');}};
  await runInNewContext(script,{document:{querySelector:()=>status},location,AbortSignal,
   fetch:async(path,init)=>{
    calls.push([path,init.method??'GET']);
    if(path===ISSUER+'/api/identity/token')return Response.json({token:'synthetic'});
    if(init.method==='POST')return Response.json({identity:'tactical'});
    return new Response(null,{status:verified});
   }});
  assert.deepEqual(calls.slice(0,3),[[ISSUER+'/api/identity/token','POST'],['/api/tactical/session','POST'],['/api/tactical/session','GET']]);
  assert.equal(calls.includes('reload'),verified===200);
  assert.equal(location.href,base+'/?scenario=industrial&difficulty=scarce-resources#briefing');
 }
});
test('temporary edge outage is not presented as a fresh login and cannot loop renewal',async()=>{
 const f=await signed();
 const response=await handle(url('/?scenario=industrial',{headers:{Cookie:COOKIE+'='+f.jwt}}),env(),{
  ...f.options,request:async()=>{throw Error('offline');}
 });
 assert.equal(response.status,503);
 const html=await response.text();
 assert.match(html,/Acceso temporalmente no disponible/);
 assert.match(html,/Volver a comprobar/);
 assert.doesNotMatch(html,/<script src=/);
 assert.doesNotMatch(html,/Entrar con ShadowOps ID/);
});
