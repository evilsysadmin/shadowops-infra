/** Observe an exact live Tactics release and the existing synthetic account's
 * server-assigned campaign. No actions, injected state, artifacts or traces. */
import {createHash} from 'node:crypto';
import {pathToFileURL} from 'node:url';
const HOST='https://staging.tactics.shadowops.dpdns.org';
const ID='https://id-staging.shadowops.dpdns.org';
const SHA=/^[a-f0-9]{40}$/;
const RELEASE=/^[a-f0-9]{16}$/;
const RUN=/^run-[a-f0-9]{64}$/;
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
    ctx=await browser.newContext({viewport,ignoreHTTPSErrors:false});
    phase='login';
    const signed=await post(ctx.request,'/api/identity/login',{username:config.username,password:config.password});
    loggedIn=status(signed,204);require(loggedIn&&noStore(signed),'login');
    const cookies=await ctx.cookies([ID]);
    const sso=cookies.filter(c=>c.name==='__Host-shadowops_sso_staging');
    require(sso.length===1&&sso[0].domain===new URL(ID).hostname&&sso[0].path==='/'
      &&sso[0].secure&&sso[0].httpOnly&&sso[0].sameSite==='Lax','cookie-boundary');
    phase='navigation';page=await ctx.newPage();
    page.on('response',response=>{
     const label=responseLabel(response.url(),response.request().method(),response.request().resourceType());
     const code=response.status();
     if(label&&Number.isInteger(code)&&code>=100&&code<=599)statuses[label]=code;
    });
    const [document,worldResponse]=await Promise.all([
      page.waitForResponse(r=>canonicalDocument(r.url())&&r.request().method()==='GET'&&r.request().resourceType()==='document'&&r.status()===200,{timeout:85000}),
      page.waitForResponse(r=>r.url()===HOST+'/api/tactics/runs'&&r.request().method()==='POST'&&r.ok(),{timeout:85000}),
      page.goto(HOST+'/?shadowops=central',{waitUntil:'commit',timeout:20000})
    ]);
    phase='document';
    require(status(document,200)&&noStore(document)&&await document.headerValue('x-shadowops-release')===config.release,'document');
    require(canonicalDocument(page.url()),'canonical-navigation');
    phase='world';const current=checkpoint(await worldResponse.json());
    await page.locator('.tactics-app[data-state="ready"] canvas').waitFor({state:'visible',timeout:15000});
    if(previous)require(current[0]===previous[0]&&current[1]===previous[1],'checkpoint-changed');
    previous=current;
    phase='notes';
    const receipt=await ctx.request.get(HOST+'/release.json',{timeout:12000,maxRedirects:0,failOnStatusCode:false});
    const notes=await ctx.request.get(HOST+'/release-notes.json',{timeout:12000,maxRedirects:0,failOnStatusCode:false});
    require(status(receipt,200)&&status(notes,200)&&noStore(receipt)&&noStore(notes),'notes-http');
    checkNotes(await receipt.json(),await notes.body(),config);
    // Close page ahead of logout; no active browser requests can race revocation.
    phase='logout';await page.close();page=null;logoutStarted=true;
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
  return 'TACTICS_STAGING_BROWSER_VERIFIED source_sha='+config.source+' release='+config.release+' desktop=1280 mobile=390 same_checkpoint=true notes_hash=true logout=204';
 }catch(error){const failure=error instanceof Blocked?error:new Blocked(phase);failure.statuses=statuses;throw failure;}
 finally{if(browser){try{await browser.close();}catch{throw new Blocked('cleanup');}}}
}
if(import.meta.url===pathToFileURL(process.argv[1]??'').href){
 try{const {chromium}=await import('@playwright/test');console.log(await verify(process.env,options=>chromium.launch(options)));}
 catch(error){console.error('TACTICS_STAGING_BROWSER_BLOCKED phase='+(error instanceof Blocked?error.phase:'unexpected'));if(error instanceof Blocked&&error.statuses)console.error('TACTICS_BROWSER_OBSERVED_STATUSES '+JSON.stringify(error.statuses));process.exitCode=1;}
}
