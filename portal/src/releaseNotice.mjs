// Only the canonical protected staging catalogue owns this monitor.
const ISSUER='https://id-staging.shadowops.dpdns.org';
const SESSION='/api/universe-portal/session';
export const POLL_INTERVAL=120000;
export const FOCUS_COOLDOWN=15000;
export const validSHA=value=>typeof value==='string' && /^[a-f0-9]{40}$/.test(value);
const options=credentials=>({credentials,cache:'no-store',redirect:'error',signal:AbortSignal.timeout(8000)});

async function renewSession(request) {
  // Same silent exchange as the edge login bootstrap, but never navigate.
  const response=await request(ISSUER+'/api/identity/token',{
    ...options('include'),method:'POST',headers:{'Content-Type':'application/json'},body:'{}',
  });
  if(!response.ok) return false;
  const value=await response.json();
  if(typeof value.token!=='string'||value.token.length===0||value.token.length>8192) return false;
  const session=await request(SESSION,{
    ...options('same-origin'),method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({token:value.token}),
  });
  if(!session.ok) return false;
  const verified=await request(SESSION,options('same-origin'));
  return verified.ok;
}
export async function readPublishedRelease(request=fetch){
  try{
    const read=()=>request('/release.json',options('same-origin'));
    let response=await read();
    // Cookie expiry or one transient 401 is not a newer release. One bounded
    // silent renewal, then retry exactly once. Fail closed without navigation.
    if(response.status===401){
      if(!await renewSession(request)) return null;
      response=await read();
    }
    if(!response.ok || response.headers.get('content-type')?.split(';')[0].trim()!=='application/json') return null;
    const receipt=await response.json();
    const auth=receipt?.authentication;
    return validSHA(receipt?.build)&&receipt.environment==='staging'&&
      auth?.provider==='shadowops-id'&&auth.audience==='universe-portal'&&auth.required===true
      ?receipt.build:null;
  }catch{return null;}
}

export function createReleaseMonitor({running,read=readPublishedRelease,visible=()=>true,
  now=()=>Date.now(),onUpdate=()=>{},onStatus=()=>{}}){
  let pending=false,stopped=false,last=-Infinity,latest=null,dismissed=null;
  async function check(){
    if(stopped||pending||!validSHA(running)||!visible()||now()-last<FOCUS_COOLDOWN)return;
    pending=true;last=now();onStatus("checking");
    try{
      const sha=await read();
      if(stopped)return;
      if(!validSHA(sha)){onStatus("unavailable");return;}
      latest=sha===running?null:sha;
      onUpdate(latest!==dismissed?latest:null);
      onStatus(latest?"newer":"current");
    }catch{if(!stopped)onStatus("unavailable");/* keep the last verified notice */}
    finally{pending=false;}
  }
  return {check,dismiss(){dismissed=latest;onUpdate(null);},stop(){stopped=true;}};
}

export function mountReleaseNotice(running,doc=document,win=window){
  if(win.location.hostname!=='staging.shadowops.dpdns.org'||!validSHA(running))return;
  doc.documentElement.dataset.sourceSha=running;
  const notice=doc.createElement('aside');
  notice.className='portal-release-notice';
  notice.hidden=true;
  notice.setAttribute('aria-label','Actualización de ShadowOps Universe');
  const message=doc.createElement('div');
  message.setAttribute('role','status');
  const title=doc.createElement('strong');title.textContent='Nueva versión disponible';
  const detail=doc.createElement('small');detail.textContent='Actualiza cuando te venga bien.';
  message.append(title,detail);
  const update=doc.createElement('button');update.type='button';update.textContent='Actualizar';
  const later=doc.createElement('button');later.type='button';later.textContent='Más tarde';
  notice.append(message,update,later);doc.body.append(notice);
  const monitor=createReleaseMonitor({running,visible:()=>!doc.hidden,onStatus:status=>{doc.documentElement.dataset.releaseCheck=status;},onUpdate:sha=>{
    notice.hidden=!sha;
    if(sha) detail.textContent=running.slice(0,7)+' → '+sha.slice(0,7)+' · Recarga cuando quieras.';
  }});
  update.addEventListener('click',()=>{if(!notice.hidden)win.location.reload();});
  later.addEventListener('click',()=>monitor.dismiss());
  const check=()=>void monitor.check();
  win.addEventListener('focus',check);doc.addEventListener('visibilitychange',check);
  const timer=win.setInterval(check,POLL_INTERVAL);
  check();
  // No forced reload or login. Resume periodic checks after BFCache restore.
  win.addEventListener('pagehide',event=>{
    if(event.persisted)return;
    monitor.stop();win.clearInterval(timer);
    win.removeEventListener('focus',check);doc.removeEventListener('visibilitychange',check);
  });
}
