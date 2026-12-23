import assert from 'node:assert/strict';
import test from 'node:test';
import {createReleaseMonitor,readPublishedRelease,FOCUS_COOLDOWN} from '../src/releaseNotice.mjs';

const running='a'.repeat(40),next='b'.repeat(40),third='c'.repeat(40);
const receipt=(build=next)=>({build,environment:'staging',authentication:{provider:'shadowops-id',audience:'universe-portal',required:true}});
const json=(value,status=200)=>new Response(JSON.stringify(value),{status,headers:{'content-type':'application/json'}});

test('compares valid protected published SHA, ignores HTML, unknown and public receipts',async()=>{
  assert.equal(await readPublishedRelease(async()=>json(receipt())),next);
  for(const response of [new Response('<html>',{headers:{'content-type':'text/html'}}),
    json({build:next,environment:'staging'}),json({...receipt(),environment:'production'}),
    json({...receipt(),build:'short'}),json(receipt(),503)]){
    assert.equal(await readPublishedRelease(async()=>response),null);
  }
});
test('single 401 silently exchanges portal token and retries the release once',async()=>{
  const calls=[];
  const request=async(url,options)=>{
    calls.push([url,options.method??'GET',options.credentials]);
    if(url==='/release.json')return calls.length===1?json({},401):json(receipt());
    if(url.includes('/identity/token')){
      assert.equal(options.body,'{}');
      return json({token:'synthetic-fixture'});
    }
    if(options.method==='POST')assert.deepEqual(JSON.parse(options.body),{token:'synthetic-fixture'});
    return json({});
  };
  assert.equal(await readPublishedRelease(request),next);
  assert.deepEqual(calls,[
    ['/release.json','GET','same-origin'],['https://id-staging.shadowops.dpdns.org/api/identity/token','POST','include'],
    ['/api/universe-portal/session','POST','same-origin'],['/api/universe-portal/session','GET','same-origin'],
    ['/release.json','GET','same-origin'],
  ]);
});
test('expired central session, unretained cookie or repeated 401 do not trigger update or retry loops',async()=>{
  for(const failure of ['issuer','verify','release']){
    let calls=0;
    const result=await readPublishedRelease(async(url,opts)=>{
      calls++;
      if(url==='/release.json')return json({},401);
      if(url.includes('/identity/token'))return failure==='issuer'?json({},401):json({token:'synthetic-fixture'});
      return failure==='verify'&&opts.method!=='POST'?json({},401):json({});
    });
    assert.equal(result,null);
    assert.ok(calls<=5);
  }
});
test('suppress duplicate and hidden requests, preserve last notice, dismiss exact SHA and detect next release or rollback',async()=>{
  let t=0,visible=true,sha=running,calls=0;
  const found=[];
  const monitor=createReleaseMonitor({running,now:()=>t,visible:()=>visible,read:async()=>{calls++;return sha;},onUpdate:s=>found.push(s)});
  await Promise.all([monitor.check(),monitor.check()]);assert.equal(calls,1);
  assert.deepEqual(found,[null]);
  t+=FOCUS_COOLDOWN;sha=next;await monitor.check();assert.equal(found.at(-1),next);
  monitor.dismiss();assert.equal(found.at(-1),null);
  t+=FOCUS_COOLDOWN;await monitor.check();assert.equal(found.at(-1),null);
  t+=FOCUS_COOLDOWN;visible=false;sha=third;await monitor.check();assert.equal(calls,3);
  visible=true;await monitor.check();assert.equal(found.at(-1),third);
  t+=FOCUS_COOLDOWN;sha=null;await monitor.check();assert.equal(found.at(-1),third);
  t+=FOCUS_COOLDOWN;sha=running;await monitor.check();assert.equal(found.at(-1),null);
  monitor.stop();t+=FOCUS_COOLDOWN;sha=next;await monitor.check();assert.equal(found.at(-1),null);
});
