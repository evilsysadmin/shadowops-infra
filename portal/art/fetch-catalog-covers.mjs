import {createHash} from 'node:crypto';
import {mkdir,readFile,writeFile,rename,rm} from 'node:fs/promises';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {join} from 'node:path';

export const COVER_BASE = 'https://pub-d97de448cf194111b3cef5f673abf96f.r2.dev/art/landing/v1/';
export const COVERS = Object.freeze([
  ['chess',84256,'52e143bda218a833ef3442019b534266ce69e6e5bead2b5c158ada4a126c7dfd'],
  ['chronicles',202990,'a66299d08e9397ad80110904aebaa059248d498f23f22de4d66b1f1cb1b89b98'],
  ['star',77970,'6f8d49cffcab94644177d7e84c4182c8b9de2834a87b82214ef824ba09ad10cd'],
  ['tactical',84318,'8f0e7832f1ffc38a077743010d5b50c18de927917efc74bb6f2c635dcc349601'],
  ['football',144218,'ec337e3cf18c0135f4c75c49dbf015de1122966aac5d7385b0d6c96bfdafda3a'],
  ['pawn',141318,'f5e73c4380635361924a01643c4da9ac2eec35e48b58a244c11dbaefe638b5ae'],
  ['billiards',103656,'be910f41a08ff0bb4b4f6127cd95ace8fc6e45bb21b09bb3c26b0f3b83c1fb5a'],
  ['bridge',231302,'591c391cbd336f7bba196e0b38e27e9a5416992b94dd08c5a5be74dce4d89cb8','bridge-cover-v2.webp'],
  ['tactics',219228,'2398de7b3587850b95249a922802f5dff78e8a2cb53bf3ee06f1e0a3d27fb941'],
  ['black-protocol',191674,'58f3c8393a1962ebec61b5d173ca9cade75baba61501b86242c9fd86eaeb7a7e'],
].map(([id,size,sha256,remoteName])=>Object.freeze({name:id+'-cover.webp',remoteName:remoteName??id+'-cover.webp',size,sha256})));

export function verifiedCover(body,cover) {
  return body.length===cover.size && body.subarray(0,4).toString()==='RIFF' &&
    body.subarray(8,12).toString()==='WEBP' &&
    createHash('sha256').update(body).digest('hex')===cover.sha256;
}

export async function fetchCover(cover,fetcher=fetch) {
  const response=await fetcher(COVER_BASE+cover.remoteName,{
    redirect:'error',signal:AbortSignal.timeout(20000),credentials:'omit',
  });
  if (!response.ok || response.headers.get('content-type')?.split(';')[0].trim()!=='image/webp' || !response.body) {
    await response.body?.cancel();
    throw new Error('R2 cover response rejected: '+cover.name);
  }
  const reader=response.body.getReader();
  const chunks=[];
  let size=0;
  try {
    while (true) {
      const {done,value}=await reader.read();
      if (done) break;
      size+=value.byteLength;
      if (size>cover.size) { await reader.cancel(); throw new Error('R2 cover exceeds pinned size: '+cover.name); }
      chunks.push(Buffer.from(value));
    }
  } finally { reader.releaseLock(); }
  const body=Buffer.concat(chunks,size);
  if (!verifiedCover(body,cover)) throw new Error('R2 cover differs from pinned bytes: '+cover.name);
  return body;
}

export async function prepareCovers(dir=fileURLToPath(new URL('../src/covers/',import.meta.url))) {
  await mkdir(dir,{recursive:true});
  // Existing local assets are reused only if they match the exact pinned bytes.
  // Never publish a partial, missing or different file.
  await Promise.all(COVERS.map(async cover=>{
    const file=join(dir,cover.name);
    const local=await readFile(file).catch(error=>{if(error.code==='ENOENT') return null;throw error;});
    if (local && verifiedCover(local,cover)) return;
    const body=await fetchCover(cover);
    const temp=file+'.'+process.pid+'.tmp';
    try { await writeFile(temp,body,{flag:'wx'}); await rename(temp,file); }
    finally { await rm(temp,{force:true}); }
  }));
  console.log('PORTAL_COVERS_VERIFIED count='+COVERS.length+' bytes='+COVERS.reduce((sum,c)=>sum+c.size,0));
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href===import.meta.url) await prepareCovers();
