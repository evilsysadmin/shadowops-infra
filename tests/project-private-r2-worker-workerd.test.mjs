// Real workerd: the compiled private-r2-godot-v1 Worker streams a >25 MiB
// object from a private R2 binding only for a live session. No network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {webcrypto} from 'node:crypto';
import {Miniflare} from 'miniflare';

const root=resolve(fileURLToPath(new URL('..',import.meta.url)));
const HOST='https://staging.blackprotocol.shadowops.dpdns.org';
const ISSUER='https://id-staging.shadowops.dpdns.org';
const COOKIE='__Host-blackprotocol_staging';
const SIZE=25*1024*1024+101;
const encode=x=>Buffer.from(JSON.stringify(x)).toString('base64url');

test('workerd: anonymous denied, live session streams private wasm, revocation denies',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'private-r2-workerd-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 // The synthetic export's wasm is larger than any Pages asset may be.
 const release=execFileSync('python3',['-c',`import sys
sys.path[:0]=["scripts","tests"]
from pathlib import Path
import test_project_private_r2_worker as fixture
import project_private_r2_worker as worker
wasm=b"\\0asm"+b"w"*(${SIZE}-5)+b"\\x17"
path,value=fixture.candidate(Path(sys.argv[1]),{**fixture.EXPORT,"index.wasm":wasm})
worker.package_worker(fixture.PROJECT,path,Path(sys.argv[1])/"edge")
print(value["release"])`,dir],{cwd:root}).toString().trim();
 const pair=await webcrypto.subtle.generateKey({name:'Ed25519'},true,['sign','verify']);
 const jwk={...await webcrypto.subtle.exportKey('jwk',pair.publicKey),kid:'workerd-fixture',use:'sig',alg:'EdDSA'};
 const now=Math.floor(Date.now()/1000);
 const claims={iss:ISSUER,aud:'blackprotocol',sub:'11111111-1111-4111-8111-111111111111',
  iat:now,nbf:now,exp:now+120,sv:1,jti:Buffer.alloc(16,13).toString('base64url')};
 const unsigned=encode({alg:'EdDSA',typ:'JWT',kid:jwk.kid})+'.'+encode(claims);
 const token=unsigned+'.'+Buffer.from(await webcrypto.subtle.sign('Ed25519',pair.privateKey,Buffer.from(unsigned))).toString('base64url');
 const proof='soc1_'+Buffer.alloc(32,6).toString('base64url');
 let live=true,idpCalls=0;
 const mf=new Miniflare({
  cf:false,compatibilityDate:'2026-07-30',
  modules:[
   {type:'ESModule',path:'entry.mjs',contents:`import {handle} from './gate.mjs';
export default {fetch(request,env){return handle(request,env,{request:(url,init)=>env.SYNTHETIC_IDENTITY.fetch(new Request(url,init))});}};`},
   {type:'ESModule',path:'gate.mjs',contents:readFileSync(join(dir,'edge','_worker.js'),'utf8')},
  ],
  bindings:{SHADOWOPS_BLACKPROTOCOL_SERVICE_CREDENTIAL:proof},
  r2Buckets:{PRIVATE_R2:'private-staging-fixture'},
  serviceBindings:{
   async SYNTHETIC_IDENTITY(req){
    idpCalls++;
    if(req.url===ISSUER+'/api/identity/jwks')return Response.json({keys:[jwk]});
    if(req.url===ISSUER+'/api/identity/freshness'){
     assert.equal(req.headers.get('Authorization'),'Bearer '+proof);
     const p=await req.json();
     if(!live)return new Response('',{status:401});
     return Response.json({issuer:ISSUER,audience:'blackprotocol',subject:p.subject,
      session_version:p.session_version,token_jti:p.token_jti,checked_at:Math.floor(Date.now()/1000),
      account_active:true,session_active:true,token_active:true});
    }
    throw Error('Test attempted unexpected upstream');
   },
  },
 });
 t.after(()=>mf.dispose());
 const bucket=await mf.getR2Bucket('PRIVATE_R2');
 const runtime=name=>readFileSync(join(dir,'candidate','runtime',name));
 for(const name of ['index.wasm','index.html'])
  await bucket.put('releases/'+release+'/'+name,runtime(name));
 const anonymous=await mf.dispatchFetch(HOST+'/index.wasm');
 assert.equal(anonymous.status,401);await anonymous.arrayBuffer();
 assert.equal(idpCalls,0);
 const yes=await mf.dispatchFetch(HOST+'/index.wasm',{headers:{Cookie:COOKIE+'='+token}});
 assert.equal(yes.status,200);
 assert.equal(yes.headers.get('Content-Type'),'application/wasm');
 assert.equal(yes.headers.get('Cross-Origin-Embedder-Policy'),'require-corp');
 const received=new Uint8Array(await yes.arrayBuffer());
 assert.equal(received.length,SIZE);
 assert.equal(received[0],0);assert.equal(received[received.length-1],23);
 // The browser keeps it and asks again: same bytes, so nothing is sent.
 const kept={Cookie:COOKIE+'='+token,'If-None-Match':yes.headers.get('ETag')};
 const unchanged=await mf.dispatchFetch(HOST+'/index.wasm',{headers:kept});
 assert.equal(unchanged.status,304);assert.equal((await unchanged.arrayBuffer()).byteLength,0);
 // Not uploaded: a missing object is a broken release, not a 404 oracle.
 const missing=await mf.dispatchFetch(HOST+'/index.pck',{headers:{Cookie:COOKIE+'='+token}});
 assert.equal(missing.status,503);await missing.arrayBuffer();
 live=false;
 const revoked=await mf.dispatchFetch(HOST+'/index.wasm',{headers:kept});
 assert.equal(revoked.status,401);await revoked.arrayBuffer();
});
