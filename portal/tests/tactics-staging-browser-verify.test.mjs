import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {context,checkNotes,checkpoint,canonicalDocument,responseLabel} from '../scripts/tactics-staging-browser-verify.mjs';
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
