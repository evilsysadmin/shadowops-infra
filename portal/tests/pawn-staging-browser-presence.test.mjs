import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {readContext,checkDocument,checkHeartbeat,verify} from '../scripts/pawn-staging-browser-presence.mjs';

const identity='https://id-staging.shadowops.dpdns.org',pawn='https://staging.pawnaction.shadowops.dpdns.org';
const sha='a'.repeat(40),release='c'.repeat(16),identitySHA='b'.repeat(40);
const env={GITHUB_REPOSITORY:'evilsysadmin/shadowops-infra',GITHUB_REPOSITORY_ID:'1421049151',
 GITHUB_EVENT_NAME:'workflow_dispatch',GITHUB_REF:'refs/heads/main',GITHUB_RUN_ATTEMPT:'1',
 GITHUB_SHA:sha,GITHUB_ACTOR:'github-actions[bot]',PRESENCE_CONFIRM:'VERIFY_PAWN_STAGING_PRESENCE',
 PRESENCE_REQUEST_ID:'123',PRESENCE_INFRA_SHA:sha,PRESENCE_IDENTITY_SHA:identitySHA,PRESENCE_PAWN_RELEASE:release,
 PORTAL_TEST_USERNAME:'portal_e2e',PORTAL_TEST_PASSWORD:'fixture-password-not-real'};
const h={'cache-control':'private, no-store'};
const reply=(status,headers=h,body={})=>({status:()=>status,headers:()=>headers,json:async()=>body});
const documentReply=({code=200,cache='private, no-store',revisions=[release],
 timings=['pawn-release;desc="'+release+'"','cfEdge;dur=2','cfCacheStatus;desc="DYNAMIC"']}={})=>({
 // Actual Chromium exposes repeated fields with newline separators in
 // provisional headers, but separate values in final response metadata.
 ...reply(code,{...h,'x-pawn-action-release':revisions.join(','),'server-timing':timings.join('\n')}),
 headerValue:async name=>name==='cache-control'?cache:null,
 headerValues:async name=>name==='x-pawn-action-release'?revisions:name==='server-timing'?timings:[],
 url:()=>pawn+'/',request:()=>({method:()=>'GET',resourceType:()=>'document'})});
const heartbeatReply=(code=204,body={phase:'lobby'})=>({...reply(code),url:()=>pawn+'/api/pawn-action/presence',
 request:()=>({method:()=>'POST',postDataJSON:()=>body})});
function fixture({heartbeat=heartbeatReply(),doc=documentReply(),logout=204,failNavigation=false}={}){
 const calls=[];
 const page={
  on(){},
  async waitForResponse(predicate){
   const value=[doc,heartbeat].find(predicate);
   assert.ok(value);return value;
  },
  async goto(url,options){calls.push('goto');assert.equal(url,pawn+'/?shadowops=central');assert.equal(options.waitUntil,'commit');if(failNavigation)throw Error('private error');},
  url:()=>pawn+'/',
  locator(selector){assert.equal(selector,'canvas.is-ready');return {waitFor:async()=>calls.push('ready')};},
  async evaluate(){calls.push('timing');return {hidden:false,timing:[release]};},
  async close(){calls.push('page-close');}
 };
 const context={
  request:{async get(url,options){assert.equal(url,identity+'/api/identity/release');assert.equal(options.maxRedirects,0);calls.push('release');return reply(200,h,{service:'shadowops-identity',environment:'staging',source_sha:identitySHA});},
   async post(url,options){
    assert.equal(options.headers.Origin,identity);assert.equal(options.maxRedirects,0);
    if(url===identity+'/api/identity/login'){calls.push('login');assert.equal(options.data.username,'portal_e2e');return reply(204);}
    assert.equal(url,identity+'/api/identity/logout');calls.push('logout');return reply(logout);
   }},
  async cookies(urls){assert.deepEqual(urls,[identity]);return [{name:'__Host-shadowops_sso_staging',domain:new URL(identity).hostname,path:'/',secure:true,httpOnly:true,sameSite:'Lax'}];},
  async newPage(){calls.push('newPage');return page;},
  async close(){calls.push('context-close');}
 };
 const launch=async()=>({newContext:async options=>{assert.equal(options.ignoreHTTPSErrors,false);return context;},close:async()=>calls.push('browser-close')});
 return {calls,launch};
}
test('exact protected context only, no alternate account',()=>{
 assert.equal(readContext(env).release,release);
 assert.equal(readContext({...env,GITHUB_ACTOR:'evilsysadmin',PRESENCE_REQUEST_ID:'',PRESENCE_INFRA_SHA:''}).release,release);
 for(const [key,value] of [['GITHUB_REF','refs/heads/feature'],['GITHUB_ACTOR','attacker'],['PRESENCE_PAWN_RELEASE',release+'\n'],
  ['GITHUB_RUN_ATTEMPT','2'],['PRESENCE_REQUEST_ID','123\n'],['PRESENCE_INFRA_SHA','d'.repeat(40)],['PORTAL_TEST_USERNAME','real-user']]){
  assert.throws(()=>readContext({...env,[key]:value}),/blocked/);
 }
});
test('requires exact document and only a real successful lobby phase',async()=>{
 await assert.doesNotReject(checkDocument(documentReply(),release));
 await assert.doesNotReject(checkDocument(documentReply({timings:['cfEdge;dur=2, pawn-release;desc="'+release+'"']}),release));
 const failure=phase=>error=>error.phase===phase;
 for(const [doc,phase] of [
  [documentReply({code:401}),'document-status'],
  [documentReply({cache:'private, x-no-store'}),'document-no-store'],
  [documentReply({revisions:['0'.repeat(16)]}),'document-release-header'],
  [documentReply({revisions:[release,release]}),'document-release-header'],
  [documentReply({timings:[]}),'document-server-timing'],
  [documentReply({timings:['pawn-release;desc="'+release+'"','pawn-release;desc="'+release+'"']}),'document-server-timing'],
  [documentReply({timings:['pawn-release;desc="'+'0'.repeat(16)+'"']}),'document-server-timing']
 ])await assert.rejects(checkDocument(doc,release),failure(phase));
 assert.doesNotThrow(()=>checkHeartbeat(heartbeatReply()));
 for(const wrong of [heartbeatReply(401),heartbeatReply(204,{phase:'playing'}),heartbeatReply(204,{phase:'lobby',subject:'not-allowed'})])assert.throws(()=>checkHeartbeat(wrong),/blocked/);
});
test('successful synthetic browser proof closes before revoking, never directly posts heartbeat',async()=>{
 const {calls,launch}=fixture();
 assert.match(await verify(env,launch),/lobby=204 visible=true exact_navigation=true logout=204/);
 assert.deepEqual(calls,['release','login','newPage','goto','ready','timing','page-close','logout','release','context-close','browser-close']);
});
test('a failed navigation or heartbeat always closes and revokes, without logging remote errors',async()=>{
 for(const failure of [{heartbeat:heartbeatReply(401)},{failNavigation:true}]){
  const {calls,launch}=fixture(failure);
  await assert.rejects(verify(env,launch),/blocked/);
  assert.deepEqual(calls.slice(-4),['page-close','logout','context-close','browser-close']);
 }
});
test('ambiguous logout never triggers a second revocation POST',async()=>{
 const {calls,launch}=fixture({logout:503});
 await assert.rejects(verify(env,launch),/blocked/);
 assert.equal(calls.filter(x=>x==='logout').length,1);
});
test('workflow installs browser before fixture secrets, PR cannot run live job',()=>{
 const flow=readFileSync(new URL('../../.github/workflows/pawn-staging-presence-verify.yml',import.meta.url),'utf8');
 const install=flow.indexOf('bash scripts/install_pawn_presence_browser.sh browser');
 const setup=readFileSync(new URL('../../scripts/install_pawn_presence_browser.sh',import.meta.url),'utf8');
 assert.ok(install>=0&&install<flow.indexOf('secrets.PORTAL_E2E_USERNAME'));
 assert.ok(flow.includes('bash scripts/install_pawn_presence_browser.sh dependencies'));
 assert.ok(setup.includes('npm install --ignore-scripts --no-audit --no-fund --package-lock=false'));
 assert.ok(setup.includes('require("@playwright/test/package.json").version!==p'));
 assert.ok(setup.includes('./node_modules/.bin/playwright install --with-deps chromium'));
 assert.doesNotMatch(flow+'\n'+setup,/cache-dependency-path|npm ci|npx playwright/);
 assert.ok(flow.includes("github.event_name == 'workflow_dispatch'"));
 assert.ok(flow.includes("github.ref == 'refs/heads/main'"));
 assert.equal(flow.match(/secrets\./g).length,2);
 assert.ok(flow.includes('node portal/scripts/pawn-staging-browser-presence.mjs'));
 assert.ok(flow.includes('node --test portal/tests/pawn-staging-browser-presence.test.mjs'));
});
