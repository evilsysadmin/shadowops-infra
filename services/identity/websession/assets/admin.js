(() => {
  const $ = id => document.getElementById(id);
  let cursor = '';
  let busy = false, paginated = false;
  const gameLabels={'chess-studio':'Chess Studio','chronicles':'Chronicles','staradvs':'Star Adventures','tactical':'Tactical ShadowOps','football':'Football','snooker':'Snooker','bridgesquad':'Bridge Squad','pawn-action':'Pawn Action','blackprotocol':'Black Protocol','tactics':'Tactics of Matthias'};
  const otherLabels={'universe-portal':'Portal ShadowOps','cka-simulator':'CKA','cyberradar':'CyberRadar'};
  const labels={...gameLabels,...otherLabels};
  const legacyHistory=['chess-studio','chronicles','cka-simulator','football','pawn-action'];
  const status = message => { $('status').textContent = message; };
  async function send(path, body) {
    return fetch(path, {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
  }
  const presenceLabels=gameLabels;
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
  function accountItem(account, recentAccessAvailable, accessHistoryAvailable, active, coveredApplications) {
    const item=document.createElement('li'); item.className='account'; item.dataset.subject=account.subject;
    const identity=document.createElement('div'); identity.className='account-identity'; const name=document.createElement('strong'); name.textContent=account.name;
    identity.append(name);
    if (Number.isFinite(Date.parse(account.createdAt))) { const created=document.createElement('small'); created.textContent='Cuenta creada: '+new Intl.DateTimeFormat('es',{dateStyle:'medium',timeStyle:'short'}).format(new Date(account.createdAt)); identity.append(created); }
    const playing=Object.entries(active || {}).filter(([game,phase])=>presenceLabels[game] && phaseLabels[phase]).map(([game,phase])=>presenceLabels[game]+' · '+phaseLabels[phase]);
    if (playing.length) { const status=document.createElement('small'); status.className='activity-now'; status.textContent=playing.join(' / '); identity.append(status); }
    if (recentAccessAvailable) { const games=(account.recentApplications || []).map(a=>labels[a.application]).filter(Boolean); const recent=document.createElement('small'); recent.textContent=games.length?'Intercambios de acceso (2 min): '+games.join(', '):'Sin intercambios recientes visibles'; identity.append(recent); }
    let accessDetails=null;
    if (accessHistoryAvailable) {
      const covered=new Set((Array.isArray(coveredApplications)?coveredApplications:legacyHistory).filter(app=>Object.hasOwn(labels,app)));
      const history=(Array.isArray(account.accessHistory)?account.accessHistory:[])
        .filter(record=>record && covered.has(record.application) && Number.isFinite(Date.parse(record.firstAt)) && Number.isFinite(Date.parse(record.lastAt)) && Date.parse(record.firstAt)<=Date.parse(record.lastAt))
        .sort((a,b)=>Date.parse(b.lastAt)-Date.parse(a.lastAt));
      const format=value=>new Intl.DateTimeFormat('es',{dateStyle:'medium',timeStyle:'short'}).format(new Date(value));
      const accessedGames=history.filter(record=>Object.hasOwn(gameLabels,record.application));
      const otherAccess=history.filter(record=>Object.hasOwn(otherLabels,record.application));
      const details=document.createElement('details'); details.className='game-access';
      const summary=document.createElement('summary');
      const headline=document.createElement('strong'); headline.textContent='Accesos por juego · '+accessedGames.length+' con registros';
      summary.append(headline);
      if(accessedGames.length){
        const latest=document.createElement('span'); latest.className='access-latest';
        latest.textContent='Último acceso: '+gameLabels[accessedGames[0].application]+' · '+format(accessedGames[0].lastAt);
        summary.append(latest);
      }
      details.append(summary);
      function section(title, rows, catalog) {
        const heading=document.createElement('h3');heading.textContent=title;details.append(heading);
        if(rows.length){
          const list=document.createElement('ul');list.className='access-records';
          for(const record of rows){
            const entry=document.createElement('li'), label=document.createElement('strong'), dates=document.createElement('div');
            label.textContent=catalog[record.application];dates.className='access-dates';
            for(const [caption,value] of [['Último',record.lastAt],['Primero',record.firstAt]]){
              const date=document.createElement('span');const time=document.createElement('time');
              time.dateTime=new Date(value).toISOString();time.textContent=format(value);date.append(caption+': ',time);dates.append(date);
            }
            entry.append(label,dates);list.append(entry);
          }
          details.append(list);
        }
        const without=Object.keys(catalog).filter(app=>covered.has(app)&&!rows.some(record=>record.application===app));
        const unknown=Object.keys(catalog).filter(app=>!covered.has(app));
        if(without.length){const empty=document.createElement('p');empty.className='access-empty';empty.textContent='Sin accesos registrados: '+without.map(app=>catalog[app]).join(' · ');details.append(empty);}
        if(unknown.length){const unavailable=document.createElement('p');unavailable.className='access-empty';unavailable.textContent='Sin cobertura de historial: '+unknown.map(app=>catalog[app]).join(' · ');details.append(unavailable);}
      }
      section('Juegos',accessedGames,gameLabels);
      section('Otros servicios',otherAccess,otherLabels);
      accessDetails=details;
    }
    const badge=document.createElement('span'); const enabled=account.state==='active' && !account.credentialsDisabled;
    badge.className=enabled?'badge':'badge disabled'; badge.textContent=enabled?'Activa':account.state==='admin-retired'?'Borrada':account.state==='admin-suspended'?'Suspendida':account.credentialsDisabled?'Acceso deshabilitado':'No activa';
    const sessions=document.createElement('div'); sessions.className='sessions';
    const count=document.createElement('strong'); count.textContent=String(account.currentSessions);
    const label=document.createElement('small'); label.textContent=account.currentSessions===1?'sesión vigente':'sesiones vigentes'; sessions.append(count,label);
    item.append(identity,badge,sessions);
    if (typeof account.subject==='string' && typeof account.name==='string' && account.state!=='admin-retired') {
      const manage=document.createElement('button'); manage.type='button'; manage.className='manage-entry'; manage.textContent='Gestionar';
      manage.setAttribute('aria-label','Gestionar cuenta '+account.name);
      manage.addEventListener('click',()=>openManagement(account.subject,account.name));
      item.append(manage);
    }
    if(accessDetails)item.append(accessDetails);
    return item;
  }
  async function load(append=false) {
    if (busy || $('manage-account').open) return; busy=true; if (!append) paginated=false; else paginated=true; status('Cargando cuentas…'); $('next').disabled=true; $('refresh').disabled=true; $('logout').disabled=true;
    try {
      const response=await send('/api/identity/admin/accounts',{after:append?cursor:'',limit:20});
      if (response.status===401) { clearObservatory(); $('account-list').replaceChildren(); $('chronicles-list').replaceChildren(); $('chronicles-status').textContent=''; $('chronicles-next').hidden=true; chroniclesCursor=''; cursor=''; $('next').hidden=true; $('signin').hidden=false; $('accounts').hidden=true; $('logout').hidden=true; status('Inicia sesión con una cuenta administradora.'); return; }
      if (!response.ok) throw Error('unavailable');
      const page=await response.json(); if (!Array.isArray(page.accounts)) throw Error('invalid');
      if (!append) $('account-list').replaceChildren();
      showObservatory(page);
      for (const [index,account] of page.accounts.entries()) $('account-list').append(accountItem(account,page.recentAccessAvailable,page.accessHistoryAvailable,page.accountActivity?.[index],page.accessHistoryApplications));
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
  const actionText={
    'native-suspend':['Suspender cuenta','Impide iniciar sesión y revoca todas las sesiones vigentes. Se podrá reactivar.'],
    'native-reactivate':['Reactivar cuenta','Restablece el acceso de la cuenta sin recuperar sesiones anteriores.'],
    'native-revoke-sessions':['Cerrar todas las sesiones','Obliga a esta cuenta a iniciar sesión de nuevo. No cambia su estado.'],
    'native-retire':['Borrar cuenta','Retira la cuenta y elimina sus credenciales y sesiones. El alias queda reservado; las partidas guardadas no se borran. No se puede reactivar.']
  };
  const dialog=$('manage-account');
  let management=null, managementBusy=false, challenge=null;
  const setManageStatus=message=>{$('manage-status').textContent=message;};
  function clearChallenge(){
    challenge=null; $('manage-alias').value=''; $('manage-password').value='';
    $('manage-alias-label').textContent='Alias de la cuenta seleccionada'; $('manage-alias-hint').textContent='';
    $('manage-confirm').hidden=true; $('manage-submit').disabled=true;
    $('manage-actions').replaceChildren(); $('manage-actions').hidden=true;
  }
  function updateManagementControls(){
    $('manage-cancel').disabled=managementBusy; $('manage-back').disabled=managementBusy;
    $('manage-alias').disabled=managementBusy; $('manage-password').disabled=managementBusy;
    const alias=$('manage-alias').value, correct=alias===management?.name;
    $('manage-submit').disabled=managementBusy || !challenge || challenge.deadline<=performance.now() ||
      !correct || !$('manage-password').value;
    if(challenge && management){
      const hint=correct?'Alias correcto. Introduce tu contraseña de administrador.'
        :alias?'No coincide con la cuenta seleccionada. Escribe «'+management.name+'», no tu alias de administrador.'
        :'Escribe el alias de la cuenta seleccionada, no tu alias de administrador.';
      if($('manage-alias-hint').textContent!==hint)$('manage-alias-hint').textContent=hint;
    }
    for(const button of $('manage-actions').querySelectorAll('button'))button.disabled=managementBusy;
  }
  function manageFailure(code){
    return code===404?'La gestión de cuentas aún no está habilitada en staging.'
      :code===401?'Sesión o contraseña no válida. Vuelve a verificar la cuenta.'
      :code===409?'La cuenta o autorización ha cambiado. Consulta de nuevo antes de continuar.'
      :code===403?'Operación no autorizada.'
      :code===429?'Demasiados intentos. Espera antes de volver a consultar.'
      :'No se pudo confirmar la operación. Actualiza el listado antes de volver a intentarlo.';
  }
  function showManagementActions(result){
    if (!Array.isArray(result.actions)) throw Error('invalid');
    const actions=result.actions.filter(action=>Object.prototype.hasOwnProperty.call(actionText,action));
    if(!actions.length){setManageStatus('Esta cuenta está protegida o no admite cambios.');return;}
    setManageStatus('Elige qué hacer con esta cuenta.');
    for(const action of actions){
      const button=document.createElement('button'); button.type='button';button.textContent=actionText[action][0];
      if(action==='native-retire')button.className='danger';
      button.addEventListener('click',()=>prepareManagement(action)); $('manage-actions').append(button);
    }
    $('manage-actions').hidden=false;
  }
  async function prepareManagement(action){
    if(managementBusy || !management || !dialog.open)return;
    const target=management; managementBusy=true; clearChallenge(); updateManagementControls();setManageStatus('Comprobando permisos…');
    try{
      const started=performance.now();
      const response=await send('/api/identity/admin/accounts/manage/prepare',{subject:target.subject,...(action?{action}:{})});
      if(!dialog.open || management!==target)return;
      if(!response.ok){setManageStatus(manageFailure(response.status));return;}
      let result;
      try{result=await response.json();}
      catch{setManageStatus('Respuesta de gestión no válida (MGMT_JSON). Cierra y actualiza el listado.');return;}
      if(!result || result.subject!==target.subject || result.name!==target.name){
        setManageStatus('La cuenta recibida no coincide con el listado (MGMT_TARGET). Cierra y actualiza el listado.');return;
      }
      if(!Array.isArray(result.actions)){
        setManageStatus('Permisos de gestión no válidos (MGMT_ACTIONS). Cierra y actualiza el listado.');return;
      }
      if(!action){showManagementActions(result);return;}
      // The server alone authorizes expiry. Date.now() may be minutes ahead
      // on a player's device. Use its response Date plus a conservative
      // monotonic UI deadline, anchored before the request and capped at TTL.
      const expires=Date.parse(result.expiresAt), serverDate=Date.parse(response.headers.get('Date'));
      const remaining=Number.isFinite(serverDate)?Math.min(60000,expires-serverDate):45000;
      const deadline=started+remaining;
      if(!result.actions.includes(action) || !Object.prototype.hasOwnProperty.call(actionText,action) || typeof result.challenge!=='string' || !result.challenge ||
        !Number.isFinite(expires) || !Number.isFinite(deadline) || deadline<=performance.now()){
        setManageStatus('La confirmación no es válida o ha caducado (MGMT_CHALLENGE). Vuelve a consultar.');return;
      }
      challenge={value:result.challenge,deadline};
      $('manage-action-title').textContent=actionText[action][0];$('manage-explanation').textContent=actionText[action][1];
      $('manage-submit').textContent=actionText[action][0];$('manage-submit').classList.toggle('danger',action==='native-retire');
      $('manage-alias-label').textContent='Escribe «'+target.name+'» para confirmar';
      $('manage-confirm').hidden=false;setManageStatus('');
    }catch{setManageStatus('No se pudo consultar la gestión (MGMT_REQUEST). Cierra y actualiza el listado.');}
    finally{managementBusy=false;updateManagementControls();if(dialog.open && challenge)$('manage-alias').focus();}
  }
  function openManagement(subject,name){
    if (busy || managementBusy || dialog.open || $('accounts').hidden)return;
    management={subject,name};clearChallenge();$('manage-name').textContent=name;dialog.showModal();prepareManagement();
  }
  function closeManagement(){
    // Clear the credential and one-time challenge before closing; the native
    // close event is asynchronous and must not race an immediately reopened row.
    clearChallenge();management=null;setManageStatus('');dialog.close();
  }
  $('manage-cancel').addEventListener('click',()=>{if(!managementBusy)closeManagement();});
  dialog.addEventListener('cancel',event=>{event.preventDefault();if(!managementBusy)closeManagement();});
  dialog.addEventListener('close',()=>{if(!dialog.open){clearChallenge();management=null;setManageStatus('');}});
  $('manage-back').addEventListener('click',()=>prepareManagement());
  $('manage-alias').addEventListener('input',updateManagementControls);
  $('manage-password').addEventListener('input',updateManagementControls);
  $('manage-confirm').addEventListener('submit',async event=>{
    event.preventDefault();updateManagementControls();
    if($('manage-submit').disabled || !management || !challenge || !dialog.open)return;
    const target=management;
    const request={challenge:challenge.value,confirmation:$('manage-alias').value,password:$('manage-password').value};
    managementBusy=true;clearChallenge();updateManagementControls();setManageStatus('Aplicando el cambio…');
    try{
      const pending=send('/api/identity/admin/accounts/manage/execute',request);
      request.password='';request.challenge='';
      const response=await pending;
      if(!dialog.open || management!==target)return;
      if(response.status!==204){setManageStatus(manageFailure(response.status));return;}
      closeManagement();await load();status('Cambio aplicado a '+target.name+'.');
    }catch{setManageStatus('No se pudo confirmar el resultado. Cierra y actualiza el listado. No se reintentará automáticamente.');}
    finally{request.password='';request.challenge='';managementBusy=false;updateManagementControls();}
  });
  setInterval(()=>{if(dialog.open && challenge && challenge.deadline<=performance.now() && !managementBusy){
    clearChallenge();setManageStatus('La autorización ha caducado. Cierra y consulta la cuenta de nuevo.');updateManagementControls();
  }},1000);
  $('chronicles-load').addEventListener('click',()=>loadChronicles());
  $('chronicles-next').addEventListener('click',()=>loadChronicles(true));
  $('refresh').addEventListener('click',()=>load()); $('next').addEventListener('click',()=>load(true));
  $('logout').addEventListener('click',async()=>{try{const response=await send('/api/identity/logout',{});if(!response.ok)throw Error('logout');clearObservatory();$('account-list').replaceChildren();$('chronicles-list').replaceChildren();$('chronicles-status').textContent='';$('chronicles-next').hidden=true;chroniclesCursor='';$('accounts').hidden=true;$('logout').hidden=true;$('signin').hidden=false;cursor='';status('Sesión cerrada.');}catch{status('No se pudo cerrar la sesión.');}});
  setInterval(()=>{if (!document.hidden && !paginated && !$("accounts").hidden && !$("accounts").contains(document.activeElement)) load();},30000);
  load();
})();
