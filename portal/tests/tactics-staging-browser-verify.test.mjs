import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {context,checkNotes,checkpoint,canonicalDocument,responseLabel,expectedRun,readOnlyCampaign} from '../scripts/tactics-staging-browser-verify.mjs';
const source='a'.repeat(40),release='b'.repeat(16);
const env={GITHUB_REPOSITORY:'evilsysadmin/shadowops-infra',GITHUB_REPOSITORY_ID:'1421049151',GITHUB_EVENT_NAME:'workflow_dispatch',
 GITHUB_REF:'refs/heads/main',GITHUB_RUN_ATTEMPT:'1',GITHUB_SHA:source,INFRA_SHA:source,GITHUB_ACTOR:'github-actions[bot]',
 GITHUB_TRIGGERING_ACTOR:'github-actions[bot]',REQUEST_ID:'123',TACTICS_SOURCE_SHA:source,TACTICS_RELEASE:release,
 PORTAL_TEST_USERNAME:'portal_e2e',PORTAL_TEST_PASSWORD:'synthetic-fixture-only'};
test('only exact owner dispatcher context and synthetic account',()=>{
 assert.equal(context(env).source,source);
 for(const bad of [{GITHUB_ACTOR:'evilsysadmin'},{GITHUB_REF:'refs/heads/other'},{GITHUB_RUN_ATTEMPT:'2'},
  {INFRA_SHA:'c'.repeat(40)},{TACTICS_RELEASE:'invalid'},{PORTAL_TEST_USERNAME:'ordinary'}]){
  assert.throws(()=>context({...env,...bad}));
 }
});
test('exact source, release and authenticated notes hash',()=>{
 const bytes=Buffer.from(JSON.stringify({schema:1,source_sha:source,entries:[{id:'one',kind:'new',text:'Nueva versión'}]}));
 const receipt={build:source,release,environment:'staging',authentication:{provider:'shadowops-id',audience:'tactics',required:true},
 files:{'release-notes.json':{bytes:bytes.length,sha256:createHash('sha256').update(bytes).digest('hex')}}};
 checkNotes(receipt,bytes,{source,release});
 for(const bad of [{build:'c'.repeat(40)},{release:'c'.repeat(16)},{environment:'production'},{authentication:{audience:'blackprotocol'}},{files:{}}]){
  assert.throws(()=>checkNotes({...receipt,...bad},bytes,{source,release}));
 }
 assert.throws(()=>checkNotes(receipt,Buffer.from('tampered'),{source,release}));
});
test('requires a remote active checkpoint, never logs the run id',()=>{
 const good={source:'remote',runId:'run-'+'c'.repeat(64),runStatus:'active',worldVersion:1};
 assert.deepEqual(checkpoint(good),[good.runId,1]);
 for(const bad of [{source:'local'},{runStatus:'defeated'},{runId:'other'},{worldVersion:-1}]){
  assert.throws(()=>checkpoint({...good,...bad}));
 }
});

test('accepts only both canonical document forms; labels fixed HTTP phases',()=>{
 const host='https://staging.tactics.shadowops.dpdns.org';
 assert.equal(canonicalDocument(host+'/'),true);
 assert.equal(canonicalDocument(host+'/?shadowops=central'),true);
 for(const wrong of [host+'/?shadowops=central&extra=1',host+'/index.html','https://foreign.invalid/']){
  assert.equal(canonicalDocument(wrong),false);
 }
 assert.equal(responseLabel(host+'/?shadowops=central','GET','document'),'document');
 assert.equal(responseLabel(host+'/api/tactics/session','POST','fetch'),'exchange');
 assert.equal(responseLabel(host+'/api/tactics/runs','POST','fetch'),'runs');
 assert.equal(responseLabel(host+'/api/tactics/runs?private=1','POST','fetch'),null);
});

const host='https://staging.tactics.shadowops.dpdns.org',identity='https://id-staging.shadowops.dpdns.org';
const slot='6172636869766f2d73656c6c61646f31',subject='11111111-1111-4111-8111-111111111111';
const run='run-'+createHash('sha256').update('shadowops:tactics:campaign-v1\0'+subject+'\0'+slot).digest('hex');
const now=()=>1000;
const session={identity:'tactics',subject,expires_at:1120};
const world={source:'remote',runId:run,runStatus:'active',worldVersion:1,state:{fixture:true}};
const response=(value,code=200,headers={'cache-control':'no-store','content-type':'application/json'})=>({
 status:()=>code,headers:()=>headers,json:async()=>value,body:async()=>Buffer.from(JSON.stringify(value)),
});
function routeFixture(url,method='POST',data={requestId:slot},auth=response({ok:true})){
 const calls=[];
 return {calls,request:()=>({url:()=>url,method:()=>method,postDataJSON:()=>data}),
  continue:async()=>calls.push(['continue']),abort:async()=>calls.push(['abort']),
  fetch:async(options)=>{calls.push(['fetch',options]);return auth;},
  fulfill:async(options)=>calls.push(['fulfill',options])
 };
}
function getFixture({worlds=[response(world),response(world)],who=response(session)}={}){
 const calls=[];
 return {calls,get:async(url,options)=>{
  calls.push([url,options]);
  if(url===host+'/api/tactics/session')return who;
  assert.equal(url,host+'/api/tactics/runs/'+run+'/bootstrap');
  return worlds.shift();
 }};
}
test('intercepts create-if-absent, reads exact existing owner checkpoint and compares bytes after rendering',async()=>{
 const api=getFixture(),guard=readOnlyCampaign(api,{now}),route=routeFixture(host+'/api/tactics/runs');
 assert.equal(expectedRun(subject),run);
 assert.throws(()=>guard.requireObserved());
 await guard.handle(route);
 guard.requireObserved();
 assert.equal(route.calls.length,1);assert.equal(route.calls[0][0],'fulfill');
 assert.equal(route.calls[0][1].status,200);
 assert.deepEqual(JSON.parse(route.calls[0][1].body),world);
 assert.match(await guard.verifyAfter(),/^[a-f0-9]{64}$/);
 assert.deepEqual(api.calls.map(([url])=>url),[
  host+'/api/tactics/session',host+'/api/tactics/runs/'+run+'/bootstrap',
  host+'/api/tactics/session',host+'/api/tactics/runs/'+run+'/bootstrap']);
 assert(api.calls.every(([,options])=>options.maxRedirects===0&&options.timeout===12000));
});
test('missing checkpoint, invalid/private slot or owner, malformed session, and changed world fail closed without POST',async()=>{
 for(const bad of [
  {who:response({...session,identity:'other'})},
  {who:response({...session,expires_at:999})},
  {who:response({...session,subject:'untrusted'})},
  {worlds:[response({},404)]},
  {worlds:[response({...world,runId:'run-'+'d'.repeat(64)})]},
  {worlds:[response(world,200,{'cache-control':'public','content-type':'application/json'})]},
 ]){
  const api=getFixture(bad),guard=readOnlyCampaign(api,{now}),route=routeFixture(host+'/api/tactics/runs');
  await guard.handle(route);
  assert.equal(route.calls[0][0],'fulfill');assert.equal(route.calls[0][1].status,409);
  assert.throws(()=>guard.requireObserved());
  await assert.rejects(guard.verifyAfter());
 }
 const changed=readOnlyCampaign(getFixture({worlds:[response(world),response({...world,state:{fixture:false}})]}),{now});
 await changed.handle(routeFixture(host+'/api/tactics/runs'));
 await assert.rejects(changed.verifyAfter());
 for(const wrong of [{requestId:'a'.repeat(32)},{requestId:slot,owner:subject}]){
  const api=getFixture(),guard=readOnlyCampaign(api,{now}),route=routeFixture(host+'/api/tactics/runs','POST',wrong);
  await guard.handle(route);assert.equal(route.calls[0][1].status,409);assert.equal(api.calls.length,0);
  await assert.rejects(guard.verifyAfter());
 }
});
test('never forwards mutation requests, and only exact authentication POSTs may fetch without redirects',async()=>{
 for(const [url,method] of [[host+'/api/tactics/runs/'+run+'/actions','POST'],[host+'/api/tactics/runs?extra=1','POST'],[host+'/api/tactics/runs','PUT'],['https://foreign.invalid/','POST']]){
  const api=getFixture(),guard=readOnlyCampaign(api,{now}),route=routeFixture(url,method);
  await guard.handle(route);assert.deepEqual(route.calls,[['abort']]);assert.equal(api.calls.length,0);
  await assert.rejects(guard.verifyAfter());
 }
 for(const url of [identity+'/api/identity/token',host+'/api/tactics/session']){
  const guard=readOnlyCampaign(getFixture(),{now}),route=routeFixture(url);
  await guard.handle(route);assert.deepEqual(route.calls.map(c=>c[0]),['fetch','fulfill']);
  assert.equal(route.calls[0][1].maxRedirects,0);
  const redirect=routeFixture(url,'POST',{},response({},307));
  await guard.handle(redirect);assert.deepEqual(redirect.calls.map(c=>c[0]),['fetch','abort']);
 }
});
