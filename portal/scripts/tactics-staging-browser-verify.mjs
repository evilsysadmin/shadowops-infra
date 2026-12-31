/** Observe the exact protected Tactics release and an already-existing
 * synthetic campaign. The browser's create-if-absent POST is intercepted;
 * only the real owner-scoped GET bootstrap can supply its world. No game
 * writes, state fixtures, artifacts or traces. */
import {createHash} from 'node:crypto';
import {pathToFileURL} from 'node:url';
const HOST='https://staging.tactics.shadowops.dpdns.org';
const ID='https://id-staging.shadowops.dpdns.org';
const SHA=/^[a-f0-9]{40}$/;
const RELEASE=/^[a-f0-9]{16}$/;
const RUN=/^run-[a-f0-9]{64}$/;
const SUBJECT=/^[0-9a-f]{8}-[0-9a-f]{4}-4[a-f0-9]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
// The game transport uses this fixed public campaign slot and derives the
// owner-bound run ID from the authenticated session, not from client input.
const DEFAULT_SLOT='6172636869766f2d73656c6c61646f31';
const HTTP={timeout:12000,maxRedirects:0,failOnStatusCode:false};
const MAX_WORLD=1024*1024;
class Blocked extends Error { constructor(phase){super('Tactics verification blocked');this.phase=phase;} }
const require=(value,phase)=>{if(!value)throw new Blocked(phase);};
const noStore=response=>String(response?.headers()['cache-control']??'').toLowerCase().split(',').some(v=>v.trim()==='no-store');
const status=(response,expected)=>response?.status()===expected;
export function canonicalDocument(url){
 // The protected Worker may reload the same requested central entry, not
 // navigate to a query-free root. Both exact canonical forms are valid.
 return url===HOST+'/'||url===HOST+'/?shadowops=central';
}
export function responseLabel(url,method,resource){
 if(canonicalDocument(url)&&method==='GET'&&resource==='document')return 'document';
 if(url===ID+'/api/identity/token'&&method==='POST')return 'token';
 if(url===HOST+'/api/tactics/session'&&(method==='POST'||method==='GET'))return method==='POST'?'exchange':'session';
 if(url===HOST+'/api/tactics/runs'&&method==='POST')return 'runs';
 if(url===HOST+'/_shadowops/session.js'&&method==='GET')return 'bootstrap';
 return null;
}

export function context(env){
 const source=env.TACTICS_SOURCE_SHA??'',release=env.TACTICS_RELEASE??'';
 require(env.GITHUB_REPOSITORY==='evilsysadmin/shadowops-infra'&&env.GITHUB_REPOSITORY_ID==='1421049151'
  &&env.GITHUB_EVENT_NAME==='workflow_dispatch'&&env.GITHUB_REF==='refs/heads/main'
  &&env.GITHUB_RUN_ATTEMPT==='1'&&SHA.test(env.GITHUB_SHA??'')&&env.INFRA_SHA===env.GITHUB_SHA
  &&env.GITHUB_ACTOR==='github-actions[bot]'&&env.GITHUB_TRIGGERING_ACTOR==='github-actions[bot]'
  &&/^[1-9][0-9]{0,18}$/.test(env.REQUEST_ID??'')&&SHA.test(source)&&RELEASE.test(release),'context');
 require(env.PORTAL_TEST_USERNAME==='portal_e2e'&&typeof env.PORTAL_TEST_PASSWORD==='string'
  &&env.PORTAL_TEST_PASSWORD.length>=15&&env.PORTAL_TEST_PASSWORD.length<=1024,'fixture');
 return {source,release,username:env.PORTAL_TEST_USERNAME,password:env.PORTAL_TEST_PASSWORD};
}
export function checkNotes(release,bytes,config){
 require(release?.build===config.source&&release.release===config.release&&release.environment==='staging'
  &&release.authentication?.provider==='shadowops-id'&&release.authentication?.audience==='tactics'
  &&release.authentication?.required===true,'release');
 const receipt=release.files?.['release-notes.json'];
 require(receipt&&Number.isInteger(receipt.bytes)&&receipt.bytes>0&&receipt.bytes<=4096
  &&/^[a-f0-9]{64}$/.test(receipt.sha256)&&bytes.length===receipt.bytes
  &&createHash('sha256').update(bytes).digest('hex')===receipt.sha256,'notes-hash');
 const notes=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
 require(notes.schema===1&&notes.source_sha===config.source&&Array.isArray(notes.entries)
  &&notes.entries.length>0&&notes.entries.length<=12,'notes-schema');
}
export function checkpoint(world){
 require(world?.source==='remote'&&RUN.test(world.runId??'')&&world.runStatus==='active'
  &&Number.isSafeInteger(world.worldVersion)&&world.worldVersion>=0,'checkpoint');
 return [world.runId,world.worldVersion];
}
export function expectedRun(subject){
 require(SUBJECT.test(subject??''),'session-subject');
 return 'run-'+createHash('sha256').update('shadowops:tactics:campaign-v1\0'+subject+'\0'+DEFAULT_SLOT).digest('hex');
}
async function existingCampaign(request,now){
 const session=await request.get(HOST+'/api/tactics/session',HTTP);
 require(status(session,200)&&noStore(session),'session-read');
 const who=await session.json();
 require(who?.identity==='tactics'&&SUBJECT.test(who.subject??'')
  &&Number.isSafeInteger(who.expires_at)&&who.expires_at>now()&&who.expires_at<=now()+125,'session-read');
 const id=expectedRun(who.subject);
 const response=await request.get(HOST+'/api/tactics/runs/'+id+'/bootstrap',HTTP);
 // A missing campaign is deliberately a hard stop, never an invitation to
 // retry the create endpoint. Do not retain or print account/run identifiers.
 require(status(response,200)&&noStore(response)
  &&String(response.headers()['content-type']??'').toLowerCase().startsWith('application/json'),'checkpoint-read');
 const bytes=await response.body();
 require(bytes.length>0&&bytes.length<=MAX_WORLD,'checkpoint-size');
 const world=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
 require(checkpoint(world)[0]===id,'checkpoint-owner');
 return {bytes,fingerprint:createHash('sha256').update(bytes).digest('hex')};
}
// Route all browser requests before navigation, with service workers blocked.
// The only POSTs allowed through are the two fixed authentication exchanges.
// A successful synthetic campaign read uses real authenticated response bytes,
// never a fabricated world. All other unsafe methods are aborted.
export function readOnlyCampaign(request,{now=()=>Math.floor(Date.now()/1000)}={}){
 let seen=null,failed=false,denied=false;
 const read=()=>existingCampaign(request,now);
 return {
  async handle(route){
   const req=route.request(),method=req.method(),url=req.url();
   if(['GET','HEAD','OPTIONS'].includes(method)){
    await route.continue();return;
   }
   if(method==='POST'&&[ID+'/api/identity/token',HOST+'/api/tactics/session'].includes(url)){
    try{
     // Never let an authentication POST follow a 307/308 to another route.
     const response=await route.fetch({maxRedirects:0,timeout:12000});
     require(status(response,200)&&noStore(response),'auth-exchange');
     await route.fulfill({response});
    }catch{failed=true;await route.abort();}
    return;
   }
   if(method==='POST'&&url===HOST+'/api/tactics/runs'){
    try{
     const body=req.postDataJSON();
     require(body?.requestId===DEFAULT_SLOT&&Object.keys(body).length===1,'campaign-slot');
     const current=await read();
     require(seen===null||current.fingerprint===seen,'checkpoint-changed');
     seen=current.fingerprint;
     await route.fulfill({status:200,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'},body:current.bytes});
    }catch{
     failed=true;
     // Fail promptly with a finite error; do not forward the intercepted POST
     // or expose raw exception text, subject, run ID, token or server response.
     await route.fulfill({status:409,headers:{'Content-Type':'application/json','Cache-Control':'no-store'},body:'{"detail":"Existing synthetic checkpoint unavailable"}'});
    }
    return;
   }
   denied=true;await route.abort();
  },
  requireObserved(){require(!failed&&!denied&&seen!==null,'read-only-route');},
  async verifyAfter(){
   require(!failed&&!denied&&seen!==null,'read-only-route');
   const current=await read();require(!failed&&!denied&&current.fingerprint===seen,'checkpoint-changed');
   return seen;
  }
 };
}
const post=(request,path,data)=>request.post(ID+path,{
 data,headers:{Origin:ID,'Content-Type':'application/json'},timeout:12000,maxRedirects:0,failOnStatusCode:false
});
export async function verify(env,launch){
 const config=context(env);let browser,phase='launch';const statuses=Object.create(null);
 try{
  browser=await launch({args:['--use-angle=swiftshader','--enable-unsafe-swiftshader','--mute-audio']});
  let previous;
  for(const viewport of [{width:1280,height:720},{width:390,height:844}]){
   let ctx,page,loggedIn=false,logoutStarted=false;
   try{
    ctx=await browser.newContext({viewport,ignoreHTTPSErrors:false,serviceWorkers:'block'});
    phase='login';
    const signed=await post(ctx.request,'/api/identity/login',{username:config.username,password:config.password});
    loggedIn=status(signed,204);require(loggedIn&&noStore(signed),'login');
    const cookies=await ctx.cookies([ID]);
    const sso=cookies.filter(c=>c.name==='__Host-shadowops_sso_staging');
    require(sso.length===1&&sso[0].domain===new URL(ID).hostname&&sso[0].path==='/'
      &&sso[0].secure&&sso[0].httpOnly&&sso[0].sameSite==='Lax','cookie-boundary');
    const guard=readOnlyCampaign(ctx.request);
    await ctx.route('**/*',route=>guard.handle(route));
    phase='navigation';page=await ctx.newPage();
    page.on('response',response=>{
     const label=responseLabel(response.url(),response.request().method(),response.request().resourceType());
     const code=response.status();
     if(label&&Number.isInteger(code)&&code>=100&&code<=599)statuses[label]=code;
    });
    const [document,worldResponse]=await Promise.all([
      page.waitForResponse(r=>canonicalDocument(r.url())&&r.request().method()==='GET'&&r.request().resourceType()==='document'&&r.status()===200,{timeout:85000}),
      page.waitForResponse(r=>r.url()===HOST+'/api/tactics/runs'&&r.request().method()==='POST',{timeout:85000}),
      page.goto(HOST+'/?shadowops=central',{waitUntil:'commit',timeout:20000})
    ]);
    phase='document';
    require(status(document,200)&&noStore(document)&&await document.headerValue('x-shadowops-release')===config.release,'document');
    require(canonicalDocument(page.url()),'canonical-navigation');
    phase='world-result';require(status(worldResponse,200)&&noStore(worldResponse),'checkpoint-read');
    // The guard already decoded, owner-bound and fingerprinted the real GET
    // body before fulfilling the intercepted POST. Do not read that fulfilled
    // body's DevTools network buffer a second time (it may no longer exist).
    // The unchanged game must consume those bytes and render its actual canvas.
    guard.requireObserved();
    phase='canvas-ready';
    await page.locator('.tactics-app[data-state="ready"] canvas').waitFor({state:'visible',timeout:15000});
    phase='notes';
    const receipt=await ctx.request.get(HOST+'/release.json',{timeout:12000,maxRedirects:0,failOnStatusCode:false});
    const notes=await ctx.request.get(HOST+'/release-notes.json',{timeout:12000,maxRedirects:0,failOnStatusCode:false});
    require(status(receipt,200)&&status(notes,200)&&noStore(receipt)&&noStore(notes),'notes-http');
    checkNotes(await receipt.json(),await notes.body(),config);
    // Stop all page traffic before the final GET; the route stays in place
    // until the browser has no pages and every handler has finished.
    require(ctx.pages().length===1,'unexpected-page');
    await page.close();page=null;
    require(ctx.pages().length===0,'unexpected-page');
    await ctx.unrouteAll({behavior:'wait'});
    phase='checkpoint-after';const fingerprint=await guard.verifyAfter();
    if(previous!==undefined)require(fingerprint===previous,'checkpoint-changed');
    previous=fingerprint;
    // Close page ahead of logout; no active browser requests can race revocation.
    phase='logout';logoutStarted=true;
    const out=await post(ctx.request,'/api/identity/logout',{});
    require(status(out,204)&&noStore(out),'logout');loggedIn=false;
   }finally{
    let clean=true;
    if(page){try{await page.close();}catch{clean=false;}}
    if(loggedIn&&ctx&&!logoutStarted){try{const out=await post(ctx.request,'/api/identity/logout',{});clean=status(out,204)&&noStore(out)&&clean;}catch{clean=false;}}
    if(ctx){try{await ctx.close();}catch{clean=false;}}
    require(clean,'cleanup');
   }
  }
  return 'TACTICS_STAGING_BROWSER_VERIFIED source_sha='+config.source+' release='+config.release+' desktop=1280 mobile=390 same_checkpoint=true notes_hash=true logout=204 bootstrap_get=true writes=0';
 }catch(error){const failure=error instanceof Blocked?error:new Blocked(phase);failure.statuses=statuses;throw failure;}
 finally{if(browser){try{await browser.close();}catch{throw new Blocked('cleanup');}}}
}
if(import.meta.url===pathToFileURL(process.argv[1]??'').href){
 try{const env={...process.env};delete process.env.PORTAL_TEST_PASSWORD;delete process.env.PORTAL_TEST_USERNAME;
  const {chromium}=await import('@playwright/test');await verify(env,options=>chromium.launch(options));
  // The trusted workflow inputs identify the exact source/release. Emit only
  // a fixed result, never any value derived from the credentials environment.
  console.log('TACTICS_STAGING_BROWSER_VERIFIED source_bound=true release_bound=true desktop=1280 mobile=390 same_checkpoint=true notes_hash=true logout=204 bootstrap_get=true writes=0');}
 catch(error){console.error('TACTICS_STAGING_BROWSER_BLOCKED phase='+(error instanceof Blocked?error.phase:'unexpected'));if(error instanceof Blocked&&error.statuses)console.error('TACTICS_BROWSER_OBSERVED_STATUSES '+JSON.stringify(error.statuses));process.exitCode=1;}
}
