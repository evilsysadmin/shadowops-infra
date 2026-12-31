/** Fixed synthetic browser gate for the two registered staging backends.
 * No screenshots, traces, account identifiers, save contents, or tokens emitted.
 * Failure is never signed as an authenticated failure/rollback authorization.
 */
import {readFile,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {pathToFileURL} from 'node:url';
import {verify as verifyTactics} from './tactics-staging-browser-verify.mjs';

const ID='https://id-staging.shadowops.dpdns.org';
const TACTICAL='https://staging.tactical.shadowops.dpdns.org';
const SHA=/^[a-f0-9]{40}$/;
const SUBJECT=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const require=(ok)=>{if(!ok)throw Error('registered-auth-browser-blocked');};
const safe=response=>response?.headers()['cache-control']?.toLowerCase().split(',').some(x=>x.trim()==='no-store');
const api=(ctx,path,payload)=>ctx.request.post(ID+path,{data:payload,headers:{Origin:ID,'Content-Type':'application/json'},timeout:12000,maxRedirects:0,failOnStatusCode:false});
const canonical=url=>url===TACTICAL+'/'||url===TACTICAL+'/?shadowops=central';
const get=(ctx,path,headers={})=>ctx.request.get(TACTICAL+path,{headers,timeout:12000,maxRedirects:0,failOnStatusCode:false});

export function saveFingerprint(value){
 require(value&&Number.isSafeInteger(value.revision)&&value.revision>=0);
 if(value.status==='empty'){
  require(value.revision===0&&Object.keys(value).sort().join(',')==='revision,status');
  return 'empty';
 }
 require(value.status==='available'&&value.revision>0&&value.snapshot&&typeof value.snapshot==='object'
  &&Object.keys(value).sort().join(',')==='revision,snapshot,status');
 const raw=JSON.stringify(value);
 require(Buffer.byteLength(raw)<=513*1024);
 return createHash('sha256').update(raw).digest('hex');
}

export async function verifyTactical(env,challenge,launch,{readOnlyCanary=false}={}){
 require(env.PORTAL_TEST_USERNAME==='portal_e2e'&&typeof env.PORTAL_TEST_PASSWORD==='string'&&env.PORTAL_TEST_PASSWORD.length>=15
  &&env.PORTAL_TEST_PASSWORD.length<=1024&&SHA.test(challenge.frontend_sha)&&challenge.frontend_release===challenge.frontend_sha);
 let browser,previous;
 try{
  browser=await launch({args:['--use-angle=swiftshader','--enable-unsafe-swiftshader','--mute-audio']});
  for(const viewport of [{width:1280,height:720},{width:390,height:844}]){
   let ctx,page,loggedIn=false,logoutStarted=false;
   try{
    ctx=await browser.newContext({viewport,ignoreHTTPSErrors:false});
    require((await get(ctx,'/api/tactical/save')).status()===401);
    const signed=await api(ctx,'/api/identity/login',{username:env.PORTAL_TEST_USERNAME,password:env.PORTAL_TEST_PASSWORD});
    loggedIn=signed.status()===204;require(loggedIn&&safe(signed));
    const sso=(await ctx.cookies([ID])).filter(c=>c.name==='__Host-shadowops_sso_staging');
    require(sso.length===1&&sso[0].domain===new URL(ID).hostname&&sso[0].secure&&sso[0].httpOnly&&sso[0].path==='/'&&sso[0].sameSite==='Lax');
    page=await ctx.newPage();
    const [document]=await Promise.all([
      page.waitForResponse(r=>canonical(r.url())&&r.request().method()==='GET'&&r.request().resourceType()==='document'&&r.status()===200,{timeout:85000}),
      page.goto(TACTICAL+'/?shadowops=central',{waitUntil:'commit',timeout:20000})
    ]);
    require(canonical(page.url())&&safe(document));
    await page.locator('html[data-tactical-ready="true"]').waitFor({state:'attached',timeout:60000});
    const session=await get(ctx,'/api/tactical/session');
    const release=await get(ctx,'/release.json');
    require(session.status()===200&&safe(session)&&release.status()===200&&safe(release));
    const who=await session.json(),build=await release.json();
    require(who.identity==='tactical'&&SUBJECT.test(who.subject)&&(readOnlyCanary?who.cloud_save!==true&&who.cloud_save_probe===true:who.cloud_save===true)
      &&Number.isSafeInteger(who.expires_at)&&who.expires_at>Date.now()/1000&&build.source_sha===challenge.frontend_sha);
    const save=await get(ctx,'/api/tactical/save',{'X-Tactical-Expected-Subject':who.subject});
    require(save.status()===200&&safe(save)&&save.headers()['x-tactical-save-subject']===who.subject);
    const bytes=await save.body();require(bytes.length>0&&bytes.length<=513*1024);
    // Compare locally in the synthetic browser only. Never log the digest,
    // revision, subject or snapshot; no save write or game action is made.
    const fingerprint=saveFingerprint(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)));
    if(previous!==undefined)require(fingerprint===previous);
    previous=fingerprint;
    // Confirm mismatched subject denial before logout, without any write.
    require((await get(ctx,'/api/tactical/save',{'X-Tactical-Expected-Subject':'00000000-0000-4000-8000-000000000000'})).status()===403);
    if(readOnlyCanary){
     const denied=await ctx.request.put(TACTICAL+'/api/tactical/save',{data:'{}',headers:{
       Origin:TACTICAL,'Content-Type':'application/json','X-Tactical-Expected-Subject':who.subject},
       timeout:12000,maxRedirects:0,failOnStatusCode:false});
     require(denied.status()===403);
    }
    await page.close();page=null;logoutStarted=true;
    const out=await api(ctx,'/api/identity/logout',{});require(out.status()===204&&safe(out));loggedIn=false;
   }finally{
    let clean=true;
    if(page){try{await page.close();}catch{clean=false;}}
    if(loggedIn&&ctx&&!logoutStarted){try{const out=await api(ctx,'/api/identity/logout',{});clean=out.status()===204&&safe(out)&&clean;}catch{clean=false;}}
    if(ctx){try{await ctx.close();}catch{clean=false;}}
    require(clean);
   }
  }
  return true;
 }finally{if(browser)await browser.close();}
}

export async function verifyRegistered(env,challenge,launch,{tactics=verifyTactics,tactical=verifyTactical}={}){
 require(challenge.schema===1&&challenge.environment==='staging'&&challenge.infra_sha===env.GITHUB_SHA
  &&['predecessor-verified','committed','rolled-back'].includes(challenge.phase));
 if(challenge.lane==='registered-tactics'){
  const configured={...env,TACTICS_SOURCE_SHA:challenge.frontend_sha,TACTICS_RELEASE:challenge.frontend_release};
  const expected='TACTICS_STAGING_BROWSER_VERIFIED source_sha='+challenge.frontend_sha+' release='+challenge.frontend_release+' desktop=1280 mobile=390 same_checkpoint=true notes_hash=true logout=204 bootstrap_get=true writes=0';
  require(await tactics(configured,launch)===expected);
 }else{
  // The initial registered Tactical release is a read-only API canary.
  // The receipt proves an authenticated read journey, not writable saves.
  // Fail closed on any other mode; never fall back if an enabled PUT fails.
  require(challenge.lane==='registered-tactical'&&await tactical(env,challenge,launch,{readOnlyCanary:true})===true);
 }
 return true;
}

if(import.meta.url===pathToFileURL(process.argv[1]??'').href){
 try{
  const env={...process.env};
  const dir=join(env.RUNNER_TEMP,'registered-auth');
  const bytes=await readFile(join(dir,'challenge.json'));require(bytes.length>0&&bytes.length<=2048);
  const challenge=JSON.parse(bytes.toString('utf8'));
  const {chromium}=await import('@playwright/test');
  // Do not pass password or account data into the Chromium process.
  const childEnv={...process.env};delete childEnv.PORTAL_TEST_PASSWORD;delete childEnv.PORTAL_TEST_USERNAME;
  delete process.env.PORTAL_TEST_PASSWORD;delete process.env.PORTAL_TEST_USERNAME;
  require(await verifyRegistered(env,challenge,options=>chromium.launch({...options,env:childEnv})));
  if(challenge.lane==='registered-tactical')console.log('REGISTERED_TACTICAL_AUTH_READ_ONLY_CANARY same_checkpoint=true put_denied=true logout=204 writes=0');
  await writeFile(join(dir,'verified'),'REGISTERED_AUTH_BROWSER_OK\n',{flag:'wx',mode:0o400});
  console.log('REGISTERED_AUTH_BROWSER_OK');
 }catch{console.error('REGISTERED_AUTH_BROWSER_BLOCKED');process.exitCode=1;}
}
