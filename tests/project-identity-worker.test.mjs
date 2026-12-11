import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {resolve} from 'node:path';

const root=resolve(fileURLToPath(new URL('..',import.meta.url)));
const compile=(...args)=>execFileSync('python3',args,{cwd:root});
const tactical=compile('scripts/project_identity_worker.py','tactical-shadowops');
const example=compile('-c',`import sys
sys.path.insert(0,"scripts")
import project_identity_worker as worker
import project_onboarding as onboarding
proposal=onboarding.scaffold("example-game")
identity=onboarding.load_json(onboarding.ROOT / "config/identity/platform-contract.json")
identity["environments"]["staging"]["consumers"].append(proposal["identity_proposal"]["consumer"])
sys.stdout.buffer.write(worker.render(proposal["descriptor"],identity))`);
const load=bytes=>import('data:text/javascript;base64,'+bytes.toString('base64'));

test('rendering Tactical is byte-for-byte compatible with the reviewed standalone Worker',()=>{
 assert.deepEqual(tactical,readFileSync(resolve(root,'edge/tactical-identity-gate.mjs')));
});
test('second application receives independent host, login, routes, cookie and service namespace',async()=>{
 const gate=await load(example);
 assert.equal(gate.HOST,'staging.example-game.shadowops.dpdns.org');
 assert.equal(gate.AUDIENCE,'example-game');
 let served=0;
 const env={ASSETS:{fetch:async()=>{served++;return new Response('protected')}}};
 const base='https://'+gate.HOST;
 const login=await gate.handle(new Request(base+'/'),env);
 assert.equal(login.status,401);
 assert.match(await login.text(),/login\?app=example-game/);
 const script=await gate.handle(new Request(base+'/_shadowops/session.js'),env);
 assert.match(await script.text(),/\/api\/example-game\/session/);
 assert.equal((await gate.handle(new Request('https://staging.tactical.shadowops.dpdns.org/'),env)).status,404);
 assert.equal((await gate.handle(new Request('https://example-game-staging.pages.dev/'),env)).status,404);
 assert.equal((await gate.handle(new Request(base+'/release.json'),env)).status,401);
 assert.equal(served,0);
 assert.match(example.toString(),/__Host-example_game_staging/);
 assert.match(example.toString(),/SHADOWOPS_EXAMPLE_GAME_SERVICE_CREDENTIAL/);
 assert.doesNotMatch(example.toString(),/SHADOWOPS_TACTICAL_SERVICE_CREDENTIAL|\/api\/tactical\//);
});
test('a valid Tactical JWT and service proof cannot authorize the other application',async()=>{
 const gate=await load(example);
 const now=Math.floor(Date.now()/1000);
 const keys=await crypto.subtle.generateKey({name:'Ed25519'},true,['sign','verify']);
 const jwk=await crypto.subtle.exportKey('jwk',keys.publicKey);
 const encode=v=>Buffer.from(JSON.stringify(v)).toString('base64url');
 const subject='123e4567-e89b-42d3-a456-426614174000';
 const token=async aud=>{
  const message=encode({alg:'EdDSA',kid:'fixture'})+'.'+encode({iss:gate.ISSUER,aud,sub:subject,sv:1,jti:'fixture',iat:now-1,nbf:now-1,exp:now+60});
  return message+'.'+Buffer.from(await crypto.subtle.sign('Ed25519',keys.privateKey,new TextEncoder().encode(message))).toString('base64url');
 };
 const proof='soc1_'+'Q'.repeat(43);
 let audience='example-game';
 const options={now,request:async(u,init)=>{
  if(u.endsWith('/jwks'))return Response.json({keys:[{...jwk,kid:'fixture',use:'sig'}]});
  assert.equal(init.headers.Authorization,'Bearer '+proof);
  return Response.json({issuer:gate.ISSUER,audience,subject,session_version:1,token_jti:'fixture',account_active:true,session_active:true,token_active:true,checked_at:now});
 }};
 const exampleToken=await token('example-game');
 const tacticalToken=await token('tactical');
 const env={SHADOWOPS_EXAMPLE_GAME_SERVICE_CREDENTIAL:proof};
 await assert.rejects(()=>gate.authorize(tacticalToken,env,options),e=>e.status===401);
 await assert.rejects(()=>gate.authorize(exampleToken,{SHADOWOPS_TACTICAL_SERVICE_CREDENTIAL:proof},options),e=>e.status===503);
 assert.equal((await gate.authorize(exampleToken,env,options)).aud,'example-game');
 audience='tactical';
 await assert.rejects(()=>gate.authorize(exampleToken,env,options),e=>e.status===401);
});
