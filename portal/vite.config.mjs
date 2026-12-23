import {defineConfig} from 'vite';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

// Bind the running browser bundle to the actual checked-out commit. In the
// protected publisher GITHUB_SHA is not necessarily the admitted source SHA.
let build='';
try {
  build=execFileSync('git',['rev-parse','--verify','HEAD'],{
    cwd:fileURLToPath(new URL('.',import.meta.url)),encoding:'utf8',stdio:['ignore','pipe','ignore'],
  }).trim();
} catch { /* a source archive without Git is an unversioned local preview */ }
if(!/^[a-f0-9]{40}$/.test(build)){
  if(process.env.CI) throw new Error('Portal CI requires exact checked-out Git SHA');
  build='';
}
export default defineConfig({define:{__PORTAL_BUILD_SHA__:JSON.stringify(build)}});
