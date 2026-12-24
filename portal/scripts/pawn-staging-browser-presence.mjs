/** Observe the real, deployed Godot lobby's own heartbeat; never inject one. */
import {pathToFileURL} from 'node:url';

const IDENTITY='https://id-staging.shadowops.dpdns.org';
const PAWN='https://staging.pawnaction.shadowops.dpdns.org';
const SHA=/^[a-f0-9]{40}$/;
const RELEASE=/^[a-f0-9]{16}$/;
const REQUEST=/^[1-9][0-9]{0,18}$/;
const COOKIE='__Host-shadowops_sso_staging';

class Blocked extends Error {
 constructor(phase){super('Pawn browser presence blocked');this.phase=phase;}
}
function require(value,phase){if(!value)throw new Blocked(phase);}
export function readContext(env){
 const infra=env.GITHUB_SHA??'',identity=env.PRESENCE_IDENTITY_SHA??'',release=env.PRESENCE_PAWN_RELEASE??'';
 const request=env.PRESENCE_REQUEST_ID??'',dispatch=env.PRESENCE_INFRA_SHA??'';
 require(env.GITHUB_REPOSITORY==='evilsysadmin/shadowops-infra'&&env.GITHUB_REPOSITORY_ID==='1421049151'
  &&env.GITHUB_EVENT_NAME==='workflow_dispatch'&&env.GITHUB_REF==='refs/heads/main'
  &&env.GITHUB_RUN_ATTEMPT==='1'&&env.PRESENCE_CONFIRM==='VERIFY_PAWN_STAGING_PRESENCE'
  &&infra.length===40&&identity.length===40&&release.length===16
  &&SHA.test(infra)&&SHA.test(identity)&&RELEASE.test(release),'context');
 require(request||dispatch?REQUEST.test(request)&&request===request.trim()&&dispatch===infra&&env.GITHUB_ACTOR==='github-actions[bot]'
  :env.GITHUB_ACTOR==='evilsysadmin','actor');
 const username=env.PORTAL_TEST_USERNAME??'',password=env.PORTAL_TEST_PASSWORD??'';
 require(username==='portal_e2e'&&password.length>=15&&password.length<=1024,'fixture');
 return {infra,identity,release,request,username,password};
}
const status=(response,expected)=>response?.status()===expected;
const noStore=response=>String(response?.headers()['cache-control']??'').toLowerCase().includes('no-store');
const timing=(value,release)=>{
 const metrics=String(value??'').split(',').map(x=>x.trim()).filter(x=>x.split(';')[0].trim()==='pawn-release');
 return metrics.length===1&&metrics[0]==='pawn-release;desc="'+release+'"';
};
export async function checkDocument(response,release){
 require(status(response,200),'document-status');
 // Chromium's provisional headers can join repeated Server-Timing fields
 // with newlines. Playwright's final headerValues exposes the individual
 // fields; preserve exact release matching, including duplicate rejection.
 const [cache,revisions,timings]=await Promise.all([
  response.headerValue('cache-control'),response.headerValues('x-pawn-action-release'),
  response.headerValues('server-timing')
 ]);
 require(String(cache??'').toLowerCase().split(',').some(value=>value.trim()==='no-store'),'document-no-store');
 require(revisions.length===1&&revisions[0]===release,'document-release-header');
 require(timing(timings.join(','),release),'document-server-timing');
}
export function checkHeartbeat(response){
 require(status(response,204)&&noStore(response),'heartbeat-status');
 const payload=response.request().postDataJSON();
 require(payload&&typeof payload==='object'&&!Array.isArray(payload)
  &&Object.keys(payload).length===1&&payload.phase==='lobby','heartbeat-phase');
}
const post=(request,path,data)=>request.post(IDENTITY+path,{
 data,headers:{Origin:IDENTITY,'Content-Type':'application/json'},timeout:12000,maxRedirects:0,failOnStatusCode:false
});
export async function verify(env,launch){
 const config=readContext(env);let browser,context,page,loggedIn=false,logoutStarted=false,phase='launch';
 const observedStatuses=Object.create(null);
 try{
  browser=await launch({args:['--use-angle=swiftshader','--enable-unsafe-swiftshader','--mute-audio']});
  context=await browser.newContext({viewport:{width:1280,height:720},ignoreHTTPSErrors:false});
  const releaseCheck=async()=>{
   const response=await context.request.get(IDENTITY+'/api/identity/release',{timeout:12000,maxRedirects:0,failOnStatusCode:false});
   require(status(response,200)&&noStore(response),'identity-receipt');
   const body=await response.json();
   require(body&&Object.keys(body).length===3&&body.service==='shadowops-identity'
    &&body.environment==='staging'&&body.source_sha===config.identity,'identity-receipt');
  };
  phase='identity-before';await releaseCheck();
  phase='login';
  const signed=await post(context.request,'/api/identity/login',{username:config.username,password:config.password});
  loggedIn=status(signed,204);require(loggedIn&&noStore(signed),'login');
  const cookies=await context.cookies([IDENTITY]);
  const sso=cookies.filter(c=>c.name===COOKIE);
  require(sso.length===1&&sso[0].domain===new URL(IDENTITY).hostname&&sso[0].path==='/'
   &&sso[0].secure&&sso[0].httpOnly&&sso[0].sameSite==='Lax','cookie-boundary');
  phase='lobby-navigation';page=await context.newPage();
  const endpoints=new Map([
   [IDENTITY+'/api/identity/token','token'],[PAWN+'/?shadowops=central','callback'],
   [PAWN+'/','document'],[PAWN+'/api/pawn-action/session','exchange'],
   [PAWN+'/index.js','javascript'],[PAWN+'/index.wasm','wasm'],
   [PAWN+'/index.pck','pck'],[PAWN+'/api/pawn-action/presence','heartbeat']
  ]);
  page.on('response',response=>{
   const label=endpoints.get(response.url()),code=response.status();
   if(label&&Number.isInteger(code)&&code>=100&&code<=599)observedStatuses[label]=code;
  });
  // Observe only. The real callback script exchanges credentials; the actual
  // Godot menu-ready event must cause the browser request without a click,
  // injected event, direct API heartbeat, fake clock or restored save.
  const [document,heartbeat]=await Promise.all([
   page.waitForResponse(r=>r.url()===PAWN+'/'&&r.request().method()==='GET'&&r.request().resourceType()==='document',{timeout:85000}),
   page.waitForResponse(r=>r.url()===PAWN+'/api/pawn-action/presence'&&r.request().method()==='POST',{timeout:85000}),
   page.goto(PAWN+'/?shadowops=central',{waitUntil:'commit',timeout:20000})
  ]);
  phase='document';await checkDocument(document,config.release);
  phase='lobby-heartbeat';checkHeartbeat(heartbeat);
  require(page.url()===PAWN+'/','canonical-navigation');
  phase='visual-ready';
  await page.locator('canvas.is-ready').waitFor({state:'visible',timeout:10000});
  const observed=await page.evaluate(()=>({
   hidden:document.hidden,
   timing:performance.getEntriesByType('navigation')[0]?.serverTiming
    ?.filter(metric=>metric.name==='pawn-release').map(metric=>metric.description)??[]
  }));
  require(!observed.hidden&&observed.timing.length===1&&observed.timing[0]===config.release,'navigation-timing');
  // Close the page before revocation so recurring heartbeats cannot race logout.
  phase='close';await page.close();page=null;
  phase='logout';logoutStarted=true;
  const out=await post(context.request,'/api/identity/logout',{});
  require(status(out,204)&&noStore(out),'logout');loggedIn=false;
  phase='identity-after';await releaseCheck();
  return 'PAWN_STAGING_BROWSER_PRESENCE_VERIFIED identity_sha='+config.identity+' pawn_release='+config.release
   +' lobby=204 visible=true exact_navigation=true logout=204';
 }catch(error){
  const failure=error instanceof Blocked?error:new Blocked(phase);
  failure.statuses=observedStatuses;
  throw failure;
 }finally{
  // Fail closed on any cleanup failure; never report arbitrary browser errors
  // (which may contain cookies or credentials) and never retain a browser state.
  let cleanup=true;
  if(page){try{await page.close();}catch{cleanup=false;}}
  if(loggedIn&&context&&!logoutStarted){try{const out=await post(context.request,'/api/identity/logout',{});cleanup=status(out,204)&&noStore(out)&&cleanup;}catch{cleanup=false;}}
  if(context){try{await context.close();}catch{cleanup=false;}}
  if(browser){try{await browser.close();}catch{cleanup=false;}}
  if(!cleanup)throw new Blocked('cleanup');
 }
}

if(import.meta.url===pathToFileURL(process.argv[1]??'').href){
 try{
  const {chromium}=await import('@playwright/test');
  console.log(await verify(process.env,options=>chromium.launch(options)));
  if(process.env.PRESENCE_REQUEST_ID){
   console.log('STAGING_DISPATCH_PAWN_BROWSER_VERIFIED request_id='+process.env.PRESENCE_REQUEST_ID
    +' infra_sha='+process.env.PRESENCE_INFRA_SHA+' identity_sha='+process.env.PRESENCE_IDENTITY_SHA
    +' pawn_release='+process.env.PRESENCE_PAWN_RELEASE);
  }
 }catch(error){
  console.error('PAWN_STAGING_BROWSER_PRESENCE_BLOCKED phase='+(error instanceof Blocked?error.phase:'unexpected'));
  if(error instanceof Blocked&&error.statuses)console.error('PAWN_BROWSER_OBSERVED_STATUSES '+JSON.stringify(error.statuses));
  process.exitCode=1;
 }
}
