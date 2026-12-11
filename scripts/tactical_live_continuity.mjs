// Infra-owned observer. Dedicated staging identity only; no deploy credentials.
import {chromium} from 'playwright';
import {setTimeout as sleep} from 'node:timers/promises';
const HOST='https://staging.tactical.shadowops.dpdns.org';
const ID='https://id-staging.shadowops.dpdns.org';
const SHA=/^[a-f0-9]{40}$/;
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const STAGES=new Set(['identity_keys','identity_freshness','edge_assets','edge_configuration','edge_runtime','session']);
let browser,phase='setup',baseline=null,latest=null,changed=0,samples=0,failures=0;
let renewal=0,exchange=0;
const log=(event,data={})=>console.log(JSON.stringify({event,at:new Date().toISOString(),phase,...data}));
function endpoint(raw,method){
 try{
  const u=new URL(raw);
  if(u.origin===HOST&&u.pathname==='/api/tactical/session'&&['GET','POST'].includes(method))return 'session-'+method;
  if(u.origin===HOST&&u.pathname==='/release.json'&&method==='GET')return 'release-GET';
  if(u.origin===ID&&u.pathname==='/api/identity/token'&&method==='POST')return 'renew-POST';
 }catch{}
 return null;
}
async function sample(page,subject){
 if(new URL(page.url()).origin!==HOST)return {kind:'navigation'};
 try{return await page.evaluate(async ({expected})=>{
  async function read(path){
   try{
    const r=await fetch(path,{credentials:'same-origin',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(8000)});
    if(!r.ok)return {status:r.status};
    const reader=r.body?.getReader();
    if(!reader)return {status:r.status};
    let size=0;const chunks=[];const decoder=new TextDecoder();
    try{for(;;){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>8192){await reader.cancel();return {status:r.status};}chunks.push(decoder.decode(value,{stream:true}));}
     chunks.push(decoder.decode());return {status:r.status,data:JSON.parse(chunks.join(''))};
    }finally{reader.releaseLock();}
   }catch{return {status:0};}
  }
  const [session,release]=await Promise.all([read('/api/tactical/session'),read('/release.json')]);
  const root=document.documentElement;
  const candidate=release.data?.source_sha;
  const game=document.querySelector('#game');
  return {kind:'sample',session:session.status,release:release.status,
   sameSubject:session.data?.identity==='tactical'&&session.data?.subject===expected,
   subjectMismatch:session.status===200&&session.data?.subject!==expected,
   validExpiry:Number.isSafeInteger(session.data?.expires_at)&&session.data.expires_at>Date.now()/1000,
   sha:typeof candidate==='string'&&/^[a-f0-9]{40}$/.test(candidate)?candidate:null,
   sameDocument:globalThis.__tacticalContinuityCanary===true,
   ready:root.dataset.tacticalReady==='true',
   mission:document.body?.dataset.deployment==='deployed'&&!!game&&!document.body.inert&&getComputedStyle(game).visibility!=='hidden'&&getComputedStyle(game).display!=='none',
   uiSession:['verified','retrying','suspended','blocked'].includes(root.dataset.sessionCheck)?root.dataset.sessionCheck:'unknown'};
 },{expected:subject});}catch{return {kind:'navigation-or-transport'};}
}
function healthy(row){return row.kind==='sample'&&row.session===200&&row.release===200&&row.sameSubject&&row.validExpiry&&SHA.test(row.sha||'')&&row.ready&&row.mission&&row.uiSession==='verified';}
try{
 const username=process.env.TACTICAL_CANARY_USERNAME;
 const password=process.env.TACTICAL_CANARY_PASSWORD;
 const subject=process.env.TACTICAL_CANARY_SUBJECT;
 const seconds=Number(process.env.TACTICAL_CANARY_SECONDS||900);
 if(process.env.GITHUB_ACTIONS!=='true'||process.env.TACTICAL_CANARY_ENABLED!=='true'||!/^tacticalcanary_[a-z0-9_]{3,16}$/.test(username||'')||!password||!UUID.test(subject||'')||!Number.isInteger(seconds)||seconds<180||seconds>1200)throw Error('configuration');
 // Do not pass synthetic account credentials to Chromium child processes.
 delete process.env.TACTICAL_CANARY_USERNAME;
 delete process.env.TACTICAL_CANARY_PASSWORD;
 delete process.env.TACTICAL_CANARY_SUBJECT;
 browser=await chromium.launch({headless:true});
 const context=await browser.newContext({acceptDownloads:false,viewport:{width:1280,height:900}});
 const page=await context.newPage();
 context.on('response',response=>{
  if(phase==='setup')return;
  const name=endpoint(response.url(),response.request().method());
  if(!name)return;
  const status=response.status();
  const rawStage=response.headers()['x-tactical-identity-error'];
  const stage=STAGES.has(rawStage)?rawStage:undefined;
  if(phase==='post-release'&&status===200){if(name==='renew-POST')renewal++;if(name==='session-POST')exchange++;}
  log('http',{endpoint:name,status,...(stage?{stage}:{})});
 });
 context.on('requestfailed',request=>{if(phase!=='setup'){const name=endpoint(request.url(),request.method());if(name)log('transport',{endpoint:name});}});
 await page.goto(ID+'/login?app=tactical',{waitUntil:'domcontentloaded',timeout:30000});
 if(new URL(page.url()).origin!==ID||new URL(page.url()).pathname!=='/login')throw Error('login-origin');
 if(await page.locator('body').getAttribute('data-return-url')!==HOST+'/?shadowops=central')throw Error('login-callback');
 await page.locator('#username').fill(username);
 await page.locator('#password').fill(password);
 await page.locator('#submit').click();
 await page.waitForURL(u=>u.origin===HOST,{timeout:30000});
 await page.locator('#mission-selection').waitFor({state:'visible',timeout:60000});
 // Check identity before taking any game action; never use an unintended account.
 const check=await sample(page,subject);
 if(!check.sameSubject||!check.validExpiry)throw Error('subject-mismatch');
 await page.locator('#open-briefing').click({timeout:15000});
 await page.locator('#deploy-squad').click({timeout:15000});
 await page.waitForFunction(()=>document.body.dataset.deployment==='deployed',{},{timeout:30000});
 const first=await sample(page,subject);
 if(!healthy(first))throw Error('baseline-unavailable');
 baseline=latest=first.sha;
 await page.evaluate(()=>{globalThis.__tacticalContinuityCanary=true;});
 phase='observe';log('baseline',{sha:baseline});
 const deadline=Date.now()+seconds*1000;
 while(Date.now()<deadline){
  const row=await sample(page,subject);samples++;
  if(row.subjectMismatch)throw Error('subject-mismatch');
  const ok=healthy(row)&&row.sameDocument===true;
  if(!ok)failures++;
  if(ok&&row.sha!==latest){
   latest=row.sha;changed=Date.now();phase='post-release';renewal=exchange=0;
   log('release-changed',{sha:latest});
  }
  log('sample',{...row,healthy:ok});
  if(changed&&Date.now()-changed>=90000&&renewal>0&&exchange>0)break;
  await sleep(5000);
 }
 const observed=!!changed&&latest!==baseline&&Date.now()-changed>=90000;
 const passed=observed&&renewal>0&&exchange>0&&failures===0&&samples>=2;
 const result=passed?'pass':!changed&&failures===0?'inconclusive-no-release':'fail';
 log('result',{baseline,latest,observed,renewal,exchange,samples,failures,result});
 // Do not report a no-release window as successful acceptance.
 if(!passed)process.exitCode=2;
}catch(error){
 const allowed=['configuration','login-origin','login-callback','subject-mismatch','baseline-unavailable'];
 log('blocked',{reason:allowed.includes(error.message)?error.message:'probe-unavailable'});
 process.exitCode=1;
}finally{await browser?.close();}
