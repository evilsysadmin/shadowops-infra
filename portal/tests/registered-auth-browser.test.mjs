import test from 'node:test';
import assert from 'node:assert/strict';
import {saveFingerprint,verifyRegistered} from '../scripts/registered-auth-browser.mjs';
const sha='a'.repeat(40),release='1'.repeat(16);
const row={schema:1,environment:'staging',lane:'registered-tactics',phase:'committed',infra_sha:sha,frontend_sha:sha,frontend_release:release};
const env={GITHUB_SHA:sha};
test('fixed successful receipt requires genuine verifier completion',async()=>{
 const expected='TACTICS_STAGING_BROWSER_VERIFIED source_sha='+sha+' release='+release+' desktop=1280 mobile=390 same_checkpoint=true notes_hash=true logout=204';
 let called=0;
 const tactics=async(e)=>{called++;assert.equal(e.TACTICS_SOURCE_SHA,sha);assert.equal(e.TACTICS_RELEASE,release);return expected;};
 assert.equal(await verifyRegistered(env,row,null,{tactics}),true);
 assert.equal(called,1);
 await assert.rejects(verifyRegistered(env,row,null,{tactics:async()=>false}));
 await assert.rejects(verifyRegistered(env,{...row,phase:'candidate-failed'},null,{tactics}));
 await assert.rejects(verifyRegistered(env,{...row,lane:'other'},null,{tactics}));
 assert.equal(await verifyRegistered(env,{...row,lane:'registered-tactical',frontend_release:sha},null,{tactical:async()=>true}),true);
 await assert.rejects(verifyRegistered(env,{...row,lane:'registered-tactical',frontend_release:sha},null,{tactical:async()=>false}));
});
test('tactical synthetic read only accepts exact valid save shape',()=>{
 assert.equal(saveFingerprint({status:'empty',revision:0}),'empty');
 const sample={status:'available',revision:3,snapshot:{version:1,slots:{}}};
 assert.match(saveFingerprint(sample),/^[a-f0-9]{64}$/);
 assert.notEqual(saveFingerprint(sample),saveFingerprint({...sample,revision:4}));
 for(const row of [{status:'empty',revision:1},{status:'saved',revision:1},{status:'available',revision:0,snapshot:{}},
                  {status:'available',revision:1,snapshot:null},{status:'empty',revision:0,subject:'forbidden'}]){
  assert.throws(()=>saveFingerprint(row));
 }
});
