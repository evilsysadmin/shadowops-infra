import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {COVER_BASE,COVERS,verifiedCover,fetchCover} from '../art/fetch-catalog-covers.mjs';

test('all generated covers match pinned R2 bytes and budget',async()=>{
  assert.equal(COVERS.length,10);
  assert.equal(new Set(COVERS.map(c=>c.name)).size,10);
  assert.equal(COVERS.reduce((n,c)=>n+c.size,0),1480930);
  assert.ok(COVERS.reduce((n,c)=>n+c.size,0)<1500000);
  for(const cover of COVERS){
    assert.ok(cover.size<250000);
    assert.ok(verifiedCover(await readFile(new URL('../src/covers/'+cover.name,import.meta.url)),cover));
  }
});

test('rejects altered, oversized and non-WebP responses; requests fixed HTTPS with no credentials or redirects',async()=>{
  const cover=COVERS.find(c=>c.name==='bridge-cover.webp');
  assert.equal(cover.remoteName,'bridge-cover-v2.webp');
  const body=await readFile(new URL('../src/covers/'+cover.name,import.meta.url));
  const ok=await fetchCover(cover,async(url,options)=>{
    assert.equal(url,COVER_BASE+cover.remoteName);
    assert.equal(options.redirect,'error');
    assert.equal(options.credentials,'omit');
    return new Response(body,{headers:{'content-type':'image/webp'}});
  });
  assert.deepEqual(ok,body);
  const tampered=Buffer.from(body);tampered[100]^=1;
  for(const [data,type,status] of [
    [tampered,'image/webp',200],[Buffer.concat([body,Buffer.alloc(1)]),'image/webp',200],
    [body,'text/html',200],[body,'image/webp',503],[body.subarray(0,100),'image/webp',200]
  ]){
    await assert.rejects(fetchCover(cover,async()=>new Response(data,{status,headers:{'content-type':type}})));
  }
});
