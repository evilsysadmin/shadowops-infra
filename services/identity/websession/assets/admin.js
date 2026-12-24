(() => {
  const $ = id => document.getElementById(id);
  let cursor = '';
  let busy = false, paginated = false;
  const labels={'chess-studio':'Chess Studio','chronicles':'Chronicles','cka-simulator':'CKA','football':'Football','pawn-action':'Pawn Action'};
  const status = message => { $('status').textContent = message; };
  async function send(path, body) {
    return fetch(path, {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
  }
  const presenceLabels={...labels,tactical:'Tactical ShadowOps'};
  const phaseLabels={lobby:'En el menú',playing:'Jugando',results:'Resultados',hideout:'En el refugio',briefing:'Preparando misión',mission:'En misión',debrief:'Informe de misión'};
  function clearObservatory() {
    $('observatory').hidden=true; $('game-presence').replaceChildren(); $('presence-headline').textContent=''; $('presence-note').textContent=''; $('registration-headline').textContent=''; $('registration-note').textContent=''; $('observation-time').textContent='';
    for (const row of $('account-list').querySelectorAll('.activity-now')) row.remove();
  }
  function showObservatory(page) {
    clearObservatory();
    const snapshot=page.presence;
    const observed=Object.entries(snapshot?.games || {}).filter(([game,entry])=>presenceLabels[game] && entry?.observed===true && Number.isInteger(entry.activeUsers));
    if (observed.length && Number.isInteger(snapshot.activeUsers)) {
      $('presence-headline').textContent=snapshot.activeUsers===1?'1 jugador activo':snapshot.activeUsers+' jugadores activos';
      $('presence-note').textContent='Actividad observada durante los últimos 90 segundos; solo juegos instrumentados.';
    } else {
      $('presence-headline').textContent='Esperando señales de juego';
      $('presence-note').textContent='Todavía no hay una señal admitida desde el arranque. Esto no significa que no haya jugadores.';
    }
    for (const [game,entry] of observed) {
      const row=document.createElement('li'), name=document.createElement('strong'), detail=document.createElement('span');
      name.textContent=presenceLabels[game];
      const phases=Object.entries(entry.phases || {}).filter(([phase,count])=>phaseLabels[phase] && Number.isInteger(count) && count>0).map(([phase,count])=>phaseLabels[phase]+' · '+count);
      detail.textContent=phases.length?phases.join(' / '):'Sin presencia reciente';
      row.append(name,detail); $('game-presence').append(row);
    }
    if (Number.isInteger(page.registeredTotal) && Number.isInteger(page.registeredLast7Days)) {
      $('registration-headline').textContent=page.registeredTotal===1?'1 cuenta registrada':page.registeredTotal+' cuentas registradas';
      $('registration-note').textContent=page.registeredLast7Days===1?'1 alta en los últimos 7 días':page.registeredLast7Days+' altas en los últimos 7 días';
    }
    $('observation-time').textContent='Última consulta: '+new Intl.DateTimeFormat('es',{timeStyle:'short'}).format(new Date());
    $('observatory').hidden=false;
  }
  function accountItem(account, recentAccessAvailable, accessHistoryAvailable, active) {
    const item=document.createElement('li'); item.className='account'; item.dataset.subject=account.subject;
    const identity=document.createElement('div'); const name=document.createElement('strong'); name.textContent=account.name;
    identity.append(name);
    if (Number.isFinite(Date.parse(account.createdAt))) { const created=document.createElement('small'); created.textContent='Cuenta creada: '+new Intl.DateTimeFormat('es',{dateStyle:'medium',timeStyle:'short'}).format(new Date(account.createdAt)); identity.append(created); }
    const playing=Object.entries(active || {}).filter(([game,phase])=>presenceLabels[game] && phaseLabels[phase]).map(([game,phase])=>presenceLabels[game]+' · '+phaseLabels[phase]);
    if (playing.length) { const status=document.createElement('small'); status.className='activity-now'; status.textContent=playing.join(' / '); identity.append(status); }
    if (recentAccessAvailable) { const games=(account.recentApplications || []).map(a=>labels[a.application]).filter(Boolean); const recent=document.createElement('small'); recent.textContent=games.length?'Intercambios de acceso (2 min): '+games.join(', '):'Sin intercambios recientes visibles'; identity.append(recent); }
    if (accessHistoryAvailable) {
      const history=Array.isArray(account.accessHistory)?account.accessHistory:[];
      const details=document.createElement('details'); details.className='game-access';
      const summary=document.createElement('summary'); summary.textContent='Accesos por juego'; details.append(summary);
      const list=document.createElement('ul'); const format=value=>new Intl.DateTimeFormat('es',{dateStyle:'medium',timeStyle:'short'}).format(new Date(value));
      for (const [application,label] of Object.entries(labels)) {
        const record=history.find(a=>a && a.application===application && Number.isFinite(Date.parse(a.firstAt)) && Number.isFinite(Date.parse(a.lastAt)));
        const entry=document.createElement('li'); entry.textContent=record?`${label}: primero ${format(record.firstAt)} · último ${format(record.lastAt)}`:`${label}: sin canjes registrados`;
        list.append(entry);
      }
      details.append(list); identity.append(details);
    }
    const badge=document.createElement('span'); const enabled=account.state==='active' && !account.credentialsDisabled;
    badge.className=enabled?'badge':'badge disabled'; badge.textContent=enabled?'Activa':account.credentialsDisabled?'Acceso deshabilitado':'No activa';
    const sessions=document.createElement('div'); sessions.className='sessions';
    const count=document.createElement('strong'); count.textContent=String(account.currentSessions);
    const label=document.createElement('small'); label.textContent=account.currentSessions===1?'sesión vigente':'sesiones vigentes'; sessions.append(count,label);
    item.append(identity,badge,sessions); return item;
  }
  async function load(append=false) {
    if (busy) return; busy=true; if (!append) paginated=false; else paginated=true; status('Cargando cuentas…'); $('next').disabled=true; $('refresh').disabled=true; $('logout').disabled=true;
    try {
      const response=await send('/api/identity/admin/accounts',{after:append?cursor:'',limit:20});
      if (response.status===401) { clearObservatory(); $('account-list').replaceChildren(); $('chronicles-list').replaceChildren(); $('chronicles-status').textContent=''; $('chronicles-next').hidden=true; chroniclesCursor=''; cursor=''; $('next').hidden=true; $('signin').hidden=false; $('accounts').hidden=true; $('logout').hidden=true; status('Inicia sesión con una cuenta administradora.'); return; }
      if (!response.ok) throw Error('unavailable');
      const page=await response.json(); if (!Array.isArray(page.accounts)) throw Error('invalid');
      if (!append) $('account-list').replaceChildren();
      showObservatory(page);
      for (const [index,account] of page.accounts.entries()) $('account-list').append(accountItem(account,page.recentAccessAvailable,page.accessHistoryAvailable,page.accountActivity?.[index]));
      cursor=typeof page.next==='string'?page.next:''; $('next').hidden=!cursor;
      $('history-note').hidden=!page.accessHistoryAvailable; $('empty').hidden=$('account-list').children.length!==0; $('signin').hidden=true; $('accounts').hidden=false; $('logout').hidden=false; status('');
    } catch { clearObservatory(); $('account-list').replaceChildren(); $('chronicles-list').replaceChildren(); $('chronicles-next').hidden=true; $('next').hidden=true; $('signin').hidden=false; $('accounts').hidden=true; $('logout').hidden=true; status('No se pudieron cargar las cuentas. Inténtalo de nuevo.'); }
    finally { busy=false; $('next').disabled=false; $('refresh').disabled=false; $('logout').disabled=false; }
  }
  $('login').addEventListener('submit',async event=>{event.preventDefault();const button=event.submitter;button.disabled=true;status('Iniciando sesión…');try{const response=await send('/api/identity/login',{username:$('username').value,password:$('password').value});$('password').value='';if(!response.ok){status('No se pudo iniciar sesión. Revisa tus datos.');return;}await load();}catch{status('No se pudo conectar con Identity.');}finally{button.disabled=false;}});
  let chroniclesCursor='';
  async function loadChronicles(append=false) {
    const button=$('chronicles-load'); button.disabled=true; $('chronicles-next').disabled=true;
    $('chronicles-status').textContent='Consultando Chronicles…';
    try {
      const response=await send('/api/identity/admin/chronicles',{after:append?chroniclesCursor:''});
      if (response.status===401) throw Error('session');
      if (response.status===403) throw Error('permission');
      if (!response.ok) throw Error('unavailable');
      const page=await response.json(); if (!Array.isArray(page.accounts)) throw Error('invalid');
      if (!append) $('chronicles-list').replaceChildren();
      for (const account of page.accounts) {
        if (typeof account.subject!=='string') continue;
        const item=document.createElement('li'); const name=document.createElement('strong');
        const match=Array.from($('account-list').children).find(row=>row.dataset.subject===account.subject);
        name.textContent=match?.querySelector('strong')?.textContent || account.subject;
        const detail=document.createElement('span');
        const parts=[]; if (account.online === true) parts.push('Actividad reciente al consultar');
        if (account.lastActivity && Number.isFinite(Date.parse(account.lastActivity))) parts.push('Última actividad: '+new Intl.DateTimeFormat('es',{dateStyle:'medium',timeStyle:'short'}).format(new Date(account.lastActivity)));
        if (account.mapId) parts.push('Zona guardada: '+account.mapId);
        if (account.savedAt && Number.isFinite(Date.parse(account.savedAt))) parts.push('Guardado: '+new Intl.DateTimeFormat('es',{dateStyle:'medium',timeStyle:'short'}).format(new Date(account.savedAt)));
        if (Number.isInteger(account.savedExpeditions)) parts.push('Expediciones guardadas: '+account.savedExpeditions);
        if (Number.isInteger(account.activeQuests) && account.activeQuests>0) parts.push('Misiones activas: '+account.activeQuests);
        if (Number.isInteger(account.completedQuests) && account.completedQuests>0) parts.push('Misiones completadas: '+account.completedQuests);
        detail.textContent=parts.length?parts.join(' · '):'Sin actividad o progreso guardado disponible';
        item.append(name,document.createTextNode(' — '),detail); $('chronicles-list').append(item);
      }
      chroniclesCursor=typeof page.next==='string'?page.next:''; $('chronicles-next').hidden=!chroniclesCursor;
      $('chronicles-status').textContent=$('chronicles-list').children.length?'':'No hay actividad de cuentas compartidas en esta página.';
    } catch (error) {
      if (!append) { $('chronicles-list').replaceChildren(); $('chronicles-next').hidden=true; chroniclesCursor=''; }
      $('chronicles-status').textContent=error.message==='session'?'Tu sesión de Identity ha caducado. Vuelve a iniciar sesión.'
        :error.message==='permission'?'Tu cuenta no tiene permiso de administración en Chronicles staging.'
        :'No se pudo conectar con Chronicles. Vuelve a intentarlo.';
    }
    finally { button.disabled=false; $('chronicles-next').disabled=false; }
  }
  $('chronicles-load').addEventListener('click',()=>loadChronicles());
  $('chronicles-next').addEventListener('click',()=>loadChronicles(true));
  $('refresh').addEventListener('click',()=>load()); $('next').addEventListener('click',()=>load(true));
  $('logout').addEventListener('click',async()=>{try{const response=await send('/api/identity/logout',{});if(!response.ok)throw Error('logout');clearObservatory();$('account-list').replaceChildren();$('chronicles-list').replaceChildren();$('chronicles-status').textContent='';$('chronicles-next').hidden=true;chroniclesCursor='';$('accounts').hidden=true;$('logout').hidden=true;$('signin').hidden=false;cursor='';status('Sesión cerrada.');}catch{status('No se pudo cerrar la sesión.');}});
  setInterval(()=>{if (!document.hidden && !paginated && !$("accounts").hidden && !$("accounts").contains(document.activeElement)) load();},30000);
  load();
})();
