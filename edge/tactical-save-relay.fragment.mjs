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
