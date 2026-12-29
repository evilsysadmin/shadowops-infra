// Infra-owned Pages Worker: exact Tactical host, live Identity and no preview aliases.
// Pages edge authority. Only this server checks JWT signatures and live Identity
// freshness. No service proof, signing key or JWT is persisted in browser storage.
export const HOST='staging.tactical.shadowops.dpdns.org';
export const ISSUER='https://id-staging.shadowops.dpdns.org';
export const AUDIENCE='tactical';
const COOKIE='__Host-tactical_staging';
// workerd requires the native global receiver; Node accepts detached fetch.
const publicRequest=(...args)=>globalThis.fetch(...args);
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
class Denied extends Error{constructor(status=401,stage='session'){super('session unavailable');this.status=status;this.stage=stage;}}
const headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'};
function json(value,status=200,extra={}){return new Response(JSON.stringify(value),{status,headers:{...headers,'Content-Type':'application/json',...extra}});}
function decode(value){
 if(!/^[A-Za-z0-9_-]+$/.test(value))throw new Denied();
 return Uint8Array.from(atob(value.replace(/-/g,'+').replace(/_/g,'/')),x=>x.charCodeAt(0));
}
async function limitedBody(body,max,status){
 const reader=body?.getReader();if(!reader)return '';let bytes=0,text='';const decoder=new TextDecoder('utf-8',{fatal:true});
 try{for(;;){const {done,value}=await reader.read();if(done)break;bytes+=value.byteLength;if(bytes>max){await reader.cancel();throw new Denied(status);}text+=decoder.decode(value,{stream:true});}return text+decoder.decode();}finally{reader.releaseLock();}
}
// Public JWKS cannot authenticate a user or determine revocation. A 401
// there is dependency failure, not a user-session denial. Freshness retains
// its existing fail-closed 401 contract until Identity distinguishes callers.
function upstreamStatus(status,stage){return status===401&&stage!=='identity_keys'?401:503;}
async function upstream(request,url,init,stage){
 try{const response=await request(url,init);if(!response.ok)throw new Denied(upstreamStatus(response.status,stage),stage);return response;}
 catch(error){if(error instanceof Denied)throw error;throw new Denied(503,stage);}
}
async function bounded(response,max=32768,stage='session'){
 if(!response.ok)throw new Denied(upstreamStatus(response.status,stage),stage);
 try{
  const value=JSON.parse(await limitedBody(response.body,max,503));
  if(!value||typeof value!=='object'||Array.isArray(value))throw Error('invalid upstream envelope');
  return value;
 }catch{throw new Denied(503,stage);}
}
export async function verifyIdentityToken(token,{request=publicRequest,now=Math.floor(Date.now()/1000),subtle=crypto.subtle}={}){
 if(typeof token!=='string'||token.length>8192)throw new Denied();
 const parts=token.split('.');if(parts.length!==3)throw new Denied();
 let header,claims;
 try{header=JSON.parse(new TextDecoder().decode(decode(parts[0])));claims=JSON.parse(new TextDecoder().decode(decode(parts[1])));}catch{throw new Denied();}
 if(header.alg!=='EdDSA'||typeof header.kid!=='string'||header.kid.length>128||header.crit||header.jku||header.x5u)throw new Denied();
 if(claims.iss!==ISSUER||claims.aud!==AUDIENCE||!UUID.test(claims.sub)||!Number.isSafeInteger(claims.sv)||claims.sv<1
   ||typeof claims.jti!=='string'||!claims.jti||claims.jti.length>128
   ||![claims.iat,claims.nbf,claims.exp].every(Number.isSafeInteger)||claims.iat>now+5||claims.nbf>now+5
   ||claims.exp<=now||claims.exp<=claims.iat||claims.exp-claims.iat>120||claims.nbf<claims.iat-5)throw new Denied();
 const jwks=await bounded(await upstream(request,ISSUER+'/api/identity/jwks',{headers:{'Accept':'application/json','User-Agent':'ShadowOps-Tactical-Edge/1.0'},redirect:'manual',signal:AbortSignal.timeout(5000)},'identity_keys'),32768,'identity_keys');
 if(!Array.isArray(jwks.keys)||jwks.keys.length>20||jwks.keys.some(key=>!key||typeof key!=='object'||Array.isArray(key)))throw new Denied(503,'identity_keys');
 const matches=jwks.keys.filter(key=>key.kid===header.kid&&key.kty==='OKP'&&key.crv==='Ed25519'&&key.use==='sig'&&!key.d);
 if(matches.length!==1)throw new Denied();
 try{
  const key=await subtle.importKey('jwk',matches[0],{name:'Ed25519'},false,['verify']);
  if(!await subtle.verify({name:'Ed25519'},key,decode(parts[2]),new TextEncoder().encode(parts[0]+'.'+parts[1])))throw new Denied();
 }catch{throw new Denied();}
 return claims;
}
export async function authorize(token,env,{request=publicRequest,now=Math.floor(Date.now()/1000),subtle=crypto.subtle}={}){
 const proof=env.SHADOWOPS_TACTICAL_SERVICE_CREDENTIAL;
 if(typeof proof!=='string'||!/^soc1_[A-Za-z0-9_-]{43}$/.test(proof))throw new Denied(503,'edge_configuration');
 const claims=await verifyIdentityToken(token,{request,now,subtle});
 const response=await upstream(request,ISSUER+'/api/identity/freshness',{method:'POST',redirect:'manual',signal:AbortSignal.timeout(5000),
  headers:{'Content-Type':'application/json','Authorization':'Bearer '+proof,'User-Agent':'ShadowOps-Tactical-Edge/1.0'},
  body:JSON.stringify({subject:claims.sub,session_version:claims.sv,token_jti:claims.jti})},'identity_freshness');
 const live=await bounded(response,8192,'identity_freshness');
 if(live.issuer!==ISSUER||live.audience!==AUDIENCE||live.subject!==claims.sub||live.session_version!==claims.sv||live.token_jti!==claims.jti
  ||live.account_active!==true||live.session_active!==true||live.token_active!==true||!Number.isSafeInteger(live.checked_at)
  ||live.checked_at>now+5||now-live.checked_at>5)throw new Denied();
 return claims;
}

function cookie(request){
 const matches=(request.headers.get('Cookie')||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(COOKIE+'='));
 if(matches.length!==1)throw new Denied();return matches[0].slice(COOKIE.length+1);
}
const bootstrap=`const status=document.querySelector('[role=status]');
(async()=>{try{
 const response=await fetch('${ISSUER}/api/identity/token',{method:'POST',credentials:'include',cache:'no-store',headers:{'Content-Type':'application/json'},body:'{}',signal:AbortSignal.timeout(8000)});
 if(response.status===401){status.textContent='Entra con tu cuenta de ShadowOps ID para jugar.';return;}
 if(!response.ok)throw Error();const value=await response.json();
 const session=await fetch('/api/tactical/session',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({token:value.token}),signal:AbortSignal.timeout(8000)});
 if(!session.ok)throw Error();
 // Confirm that the browser actually retained the protected cookie before
 // retrying the original document. Never replace the selected operation URL.
 const verified=await fetch('/api/tactical/session',{credentials:'same-origin',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(8000)});
 if(!verified.ok)throw Error();location.reload();
}catch{status.textContent='El acceso con ShadowOps ID aún no está disponible. Vuelve a intentarlo en unos minutos.';}})();`;
function login(status=401){
 const unavailable=status===503;
 const body=`<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Tactical · ShadowOps ID</title><style>body{margin:0;background:#08130d;color:#f4e9d1;font:18px system-ui;min-height:100vh;display:grid;place-items:center}main{max-width:34rem;margin:1rem;padding:2rem;border:1px solid #52634c;border-radius:18px}a,button{display:inline-block;padding:14px 18px;background:#d6c18b;color:#132115;border:0;border-radius:9px;font:inherit;text-decoration:none}p{line-height:1.6}small{color:#b8c8ad}a:focus-visible,button:focus-visible{outline:3px solid #9ef4b1;outline-offset:4px}</style><main><small>TACTICAL SHADOWOPS</small><h1>${unavailable?'Acceso temporalmente no disponible':'Tu cuenta ShadowOps ID'}</h1><p role="status">${unavailable?'No se ha podido comprobar el acceso a Tactical. Conservamos la operación solicitada.':'Comprobando tu sesión…'}</p>${unavailable?'<a href="">Volver a comprobar</a>':'<a href="'+ISSUER+'/login?app=tactical">Entrar con ShadowOps ID</a>'}<p><small>Una operación táctica protegida mediante ShadowOps ID.</small></p></main>${unavailable?'':'<script src="/_shadowops/session.js" defer></script>'}</html>`;
 return new Response(body,{status,headers:{...headers,'Content-Type':'text/html; charset=utf-8',
  'Content-Security-Policy':`default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self' ${ISSUER}; base-uri 'none'; frame-ancestors 'none'; form-action ${ISSUER}`}});
}
// Form POST navigation for static games (PRG): an authenticated same-origin
// form posted to a page path gets a 303 back to that path, with its fields in
// a short-lived cookie the page reads once. URLs stay clean and a reload never
// resubmits. Fields are user-chosen navigation state, never credentials.
export const FORM_COOKIE='__Host-shadowops_form';
const FORM_KEY=/^[a-z][a-z0-9_]{0,31}$/,FORM_MAX_FIELDS=24,FORM_MAX_VALUE=128;
const formPath=pathname=>!pathname.startsWith('/api/')&&!pathname.startsWith('/_shadowops/');
export function formHandoff(raw){
 const form=new URLSearchParams(raw),keys=[...form.keys()];
 if(keys.length>FORM_MAX_FIELDS||new Set(keys).size!==keys.length)throw new Denied(400);
 for(const [key,value] of form)if(!FORM_KEY.test(key)||value.length>FORM_MAX_VALUE||/[\u0000-\u001f\u007f]/.test(value))throw new Denied(400);
 return btoa(String.fromCharCode(...new TextEncoder().encode(form.toString()))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
function seeOther(pathname,cookie){
 return new Response(null,{status:303,headers:{...headers,'Location':pathname,...(cookie===undefined?{}:{'Set-Cookie':`${FORM_COOKIE}=${cookie}; Path=/; Secure; SameSite=Strict; Max-Age=30`})}});
}
// Private saves. Off until the origin exists: without its credential the route
// answers 404 and the session never advertises the capability.
export const SAVE_ORIGIN='https://tactical-api-staging.shadowops.dpdns.org';
const SAVE_PATH='/api/tactical/save',SAVE_LIMIT=512*1024,SAVE_PROOF=/^tsc1_[A-Za-z0-9_-]{43}$/;
// Initial activation is a read-only canary until real backup and restore are proven.
const SAVE_WRITES_ENABLED=false;
const saveReady=env=>typeof env.TACTICAL_SAVE_SERVICE_CREDENTIAL==='string'&&SAVE_PROOF.test(env.TACTICAL_SAVE_SERVICE_CREDENTIAL);
const sessionBody=(claims,env)=>({subject:claims.sub,expires_at:claims.exp,identity:'tactical',...(saveReady(env)?(SAVE_WRITES_ENABLED?{cloud_save:true}:{cloud_save_probe:true}):{})});
async function relaySave(request,url,env,options){
 if(!['GET','PUT'].includes(request.method))throw new Denied(405);
 if(url.search)throw new Denied(400);
 const put=request.method==='PUT';
 if(put&&request.headers.get('Origin')!=='https://'+HOST)throw new Denied(403);
 const claims=await authorize(cookie(request),env,options);
 if(!saveReady(env))return json({error:'not_found'},404);
 // The page says whose save it holds: another account's tab must not write here.
 if(request.headers.get('X-Tactical-Expected-Subject')!==claims.sub)throw new Denied(403);
 if(put&&!SAVE_WRITES_ENABLED)throw new Denied(403);
 if(put&&request.headers.get('Content-Type')!=='application/json')throw new Denied(415);
 let body;
 if(put)try{body=await limitedBody(request.body,SAVE_LIMIT,413);}catch(error){throw error instanceof Denied?error:new Denied(400);}
 // Only these headers travel. Cookies and caller-supplied identity never do.
 let response;
 try{response=await (options.request??publicRequest)(SAVE_ORIGIN+'/api/save',{method:request.method,redirect:'manual',signal:AbortSignal.timeout(6000),
  headers:{'Accept':'application/json','Authorization':'Bearer '+env.TACTICAL_SAVE_SERVICE_CREDENTIAL,'X-Tactical-Subject':claims.sub,'User-Agent':'ShadowOps-Tactical-Edge/1.0',...(put?{'Content-Type':'application/json'}:{})},...(put?{body}:{})});}
 catch{throw new Denied(503,'save_origin');}
 const refusal={409:'conflict',413:'too_large',422:'protected_save'}[response.status];
 if(refusal)return json({error:refusal},response.status);
 // An origin 401 is our own configuration, never the player's session.
 if(response.status!==200)throw new Denied(503,'save_origin');
 return json(await bounded(response,SAVE_LIMIT+1024,'save_origin'),200,{'X-Tactical-Save-Subject':claims.sub});
}
export async function handle(request,env,options={}){
 const url=new URL(request.url);
 if(url.hostname!==HOST)return new Response('Not found',{status:404,headers});
 if(url.pathname==='/_shadowops/session.js'&&request.method==='GET')return new Response(bootstrap,{headers:{...headers,'Content-Type':'text/javascript; charset=utf-8'}});
 try{
  if(url.pathname==='/api/tactical/session'&&request.method==='POST'){
   if(url.search||request.headers.get('Origin')!=='https://'+HOST||request.headers.get('Content-Type')!=='application/json')throw new Denied(403);
   const raw=await limitedBody(request.body,9000,413);
   let body;try{body=JSON.parse(raw);}catch{throw new Denied(400);}
   if(!body||Object.keys(body).length!==1||!Object.hasOwn(body,'token'))throw new Denied(400);
   const claims=await authorize(body.token,env,options);
   return json(sessionBody(claims,env),200,{'Set-Cookie':`${COOKIE}=${body.token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${Math.max(0,claims.exp-Math.floor(Date.now()/1000))}`});
  }
  if(url.pathname==='/api/tactical/logout'&&request.method==='POST'){
   if(url.search||request.headers.get('Origin')!=='https://'+HOST)throw new Denied(403);
   return json({signed_out:true},200,{'Set-Cookie':`${COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0`});
  }
  if(url.pathname===SAVE_PATH)return await relaySave(request,url,env,options);
  if(request.method==='POST'&&formPath(url.pathname)){
   if(url.search||request.headers.get('Origin')!=='https://'+HOST)throw new Denied(403);
   if((request.headers.get('Content-Type')||'').split(';')[0].trim().toLowerCase()!=='application/x-www-form-urlencoded')throw new Denied(415);
   await authorize(cookie(request),env,options);
   return seeOther(url.pathname,formHandoff(await limitedBody(request.body,2048,413)));
  }
  if(!['GET','HEAD'].includes(request.method))throw new Denied(405);
  const claims=await authorize(cookie(request),env,options);
  if(url.pathname==='/api/tactical/session')return json(sessionBody(claims,env));
  if(url.pathname.startsWith('/api/'))return json({error:'not_found'},404);
  let response;
  try{response=await env.ASSETS.fetch(request);}catch{throw new Denied(503,'edge_assets');}
  if(response.status>=500)throw new Denied(503,'edge_assets');
  const next=new Response(response.body,response);
  next.headers.set('Cache-Control','no-store');return next;
 }catch(error){
  const status=error instanceof Denied?error.status:503;
  // A signed-out form post lands on the login page by GET, never as a POST
  // result the browser would offer to resubmit.
  if(request.method==='POST'&&formPath(url.pathname)){
   if(status===401)return seeOther(url.pathname);
   if(error instanceof Denied&&[400,403,413,415].includes(status))return json({error:'form_rejected'},status);
  }
  if(url.pathname==='/'||url.pathname==='/index.html')return login(status===401?401:503);
  return json({error:status===401?'authentication_required':'access_unavailable'},status,status===503?{'X-Tactical-Identity-Error':error instanceof Denied?error.stage:'edge_runtime'}:{});
 }
}
export default {fetch:handle};
