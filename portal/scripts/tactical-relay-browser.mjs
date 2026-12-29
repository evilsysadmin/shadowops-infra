/** Initial staging relay verification; not a signed transaction receipt. */
import {verifyTactical} from './registered-auth-browser.mjs';
try {
 const env={...process.env};
 const childEnv={...process.env};
 delete childEnv.PORTAL_TEST_USERNAME;delete childEnv.PORTAL_TEST_PASSWORD;
 delete process.env.PORTAL_TEST_USERNAME;delete process.env.PORTAL_TEST_PASSWORD;
 if(!/^[a-f0-9]{40}$/.test(env.SOURCE_SHA))throw Error('source');
 const {chromium}=await import('@playwright/test');
 if(await verifyTactical(env,{frontend_sha:env.SOURCE_SHA,frontend_release:env.SOURCE_SHA},
    options=>chromium.launch({...options,env:childEnv}),{readOnlyCanary:true})!==true)throw Error('verify');
 console.log('TACTICAL_STAGING_RELAY_BROWSER_VERIFIED guest_denied=true same_checkpoint=true put_denied=true logout=204 writes=0');
} catch {console.error('TACTICAL_STAGING_RELAY_BROWSER_BLOCKED');process.exitCode=1;}
