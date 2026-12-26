const { chromium } = require('playwright');
const { mkdir } = require('node:fs/promises');
const path = require('node:path');
const identity = 'https://id-staging.shadowops.dpdns.org';
const check = (condition, message) => { if (!condition) throw new Error(message); };
let browser;
(async () => {
  browser = await chromium.launch({ headless: true, executablePath: process.env.IDENTITY_BROWSER_EXECUTABLE || undefined,
    args: ['--no-proxy-server', '--host-resolver-rules=MAP id-staging.shadowops.dpdns.org 127.0.0.1:19443'] });
  const artifacts = process.env.IDENTITY_BROWSER_ARTIFACTS;
  if (artifacts) await mkdir(artifacts, { recursive: true });
  for (const [name, viewport] of [['desktop', {width:1280,height:800}], ['mobile', {width:390,height:844}]]) {
    const context = await browser.newContext({viewport, ignoreHTTPSErrors:true, isMobile:name==='mobile', hasTouch:name==='mobile'});
    const page = await context.newPage(); const errors=[];
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(`${identity}/admin`);
    check(await page.locator('#observatory').isHidden(),'private presence visible before authorization');
    await page.getByLabel('Usuario', {exact:true}).fill('admin_browser');
    await page.getByLabel('Contraseña', {exact:true}).fill('correct-synthetic-password-2026');
    await page.getByRole('button', {name:'Entrar',exact:true}).click();
    await page.getByRole('heading', {name:'La comunidad',exact:true}).waitFor();
    check(await page.locator('#account-list').innerText().then(text=>text.includes('admin_browser')), 'account missing');
    check(await page.locator('#account-list').innerText().then(text=>text.includes('sesión vigente')), 'active session missing');
    check(await page.locator('#account-list').innerText().then(text=>text.includes('Intercambios de acceso (2 min): Chronicles')), 'recent access missing');
    const accountText=await page.locator('#account-list').innerText();
    check(accountText.includes('Cuenta creada:'), 'account creation date missing');
    check((await page.locator('#registration-headline').innerText()).includes('21 cuentas registradas'), 'registration total must not count only first page');
    check((await page.locator('#presence-headline').innerText()).includes('1 jugador activo'), 'observed active presence missing');
    check((await page.locator('#account-list').innerText()).includes('Pawn Action · Jugando'), 'authorized presence not matched to registered account');
    check(!(await page.locator('#game-presence').innerText()).includes('Tactical'), 'unobserved game presented as measured');
    check(accountText.includes('Accesos por juego · 2 con registros'), 'access history summary or game count missing');
    const card=page.locator('#account-list li.account').first();
    check((await card.locator('.access-latest').textContent()).includes('Black Protocol'), 'latest game not shown or portal counted as game');
    await card.locator('.game-access summary').click();
    const accessText=await card.locator('.game-access').innerText();
    check(accessText.includes('Chronicles') && accessText.includes('Primero:') && accessText.includes('Último:'), 'Chronicles access dates missing');
    check((await card.locator('.access-records').first().locator('li').first().innerText()).includes('Black Protocol'), 'recorded games not ordered by latest access');
    for (const game of ['Chess Studio','Star Adventures','Tactical ShadowOps','Football','Snooker','Bridge Squad','Pawn Action','Tactics of Matthias','CKA','CyberRadar']) check(accessText.includes(game), `${game} access coverage missing`);
    check(accessText.includes('Otros servicios') && accessText.includes('Portal ShadowOps'), 'portal and tools not separated');
    check(accessText.includes('Sin accesos registrados:') && !accessText.includes('Sin cobertura de historial:'), 'covered but unobserved games not distinguished');
    check(await card.locator('time[datetime]').count()===6, 'record dates must have semantic timestamps');
    check(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'access details overflow viewport');
    check(await page.locator('#history-note').isVisible(), 'history scope is not explained');
    check(await page.getByRole('link',{name:'Abrir Chronicles staging'}).getAttribute('href')==='https://staging.chronicles.shadowops.dpdns.org/', 'Chronicles staging link missing');
    let chroniclesStatus=403;
    await page.route('**/api/identity/admin/chronicles', route => route.fulfill({status:chroniclesStatus,contentType:'application/json',body:JSON.stringify({accounts:[{subject:'11111111-1111-4111-8111-111111111111',mapId:'town',savedExpeditions:2,online:true,completedQuests:3}]})}));
    await page.getByRole('button',{name:'Consultar actividad'}).click();
    await page.getByText('Tu cuenta no tiene permiso de administración en Chronicles staging.').waitFor();
    if (artifacts) await page.screenshot({path:path.join(artifacts,`identity-admin-denied-${name}.png`)});
    chroniclesStatus=503;
    await page.getByRole('button',{name:'Consultar actividad'}).click();
    await page.getByText('No se pudo conectar con Chronicles. Vuelve a intentarlo.').waitFor();
    if (artifacts) await page.screenshot({path:path.join(artifacts,`identity-admin-unavailable-${name}.png`)});
    chroniclesStatus=200;
    await page.getByRole('button',{name:'Consultar actividad'}).click();
    await page.getByText('Zona guardada: town', {exact:false}).waitFor();
    check((await page.locator('#chronicles-list').innerText()).includes('admin_browser'), 'Chronicles activity not matched to account');
    check((await page.locator('#chronicles-list').innerText()).includes('Actividad reciente al consultar'), 'recent activity missing');
    check((await page.locator('#chronicles-list').innerText()).includes('Misiones completadas: 3'), 'completed quests missing');
    check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'admin page overflows viewport');
    if (artifacts) await page.screenshot({path:path.join(artifacts,`identity-admin-${name}.png`)});
    // Exercise the real Observatorio browser UI with an isolated action transport.
    // The backend verifies permissions, exact target versions and one-time challenge
    // separately against a disposable Mongo replica.
    const rows=page.locator('#account-list li.account');
    const protectedRow=rows.filter({has:page.getByRole('button',{name:'Gestionar cuenta admin_browser',exact:true})});
    const ordinaryRow=rows.filter({hasNot:page.getByRole('button',{name:'Gestionar cuenta admin_browser',exact:true})}).first();
    const target=await ordinaryRow.getAttribute('data-subject');
    const targetName=await ordinaryRow.locator('strong').first().textContent();
    // Do not mock the initial preview or the action challenge: this is the
    // same real browser-to-native handler contract as staging, without writes.
    const realPreview=page.waitForResponse(r=>r.url().endsWith('/api/identity/admin/accounts/manage/prepare'));
    await ordinaryRow.getByRole('button',{name:'Gestionar cuenta '+targetName,exact:true}).click();
    check((await realPreview).status()===200,'real preview HTTP contract failed');
    await page.getByText('Elige qué hacer con esta cuenta.').waitFor();
    // A client clock five minutes ahead must not reject a real server challenge.
    await page.evaluate(()=>{window.originalManagementDateNow=Date.now;Date.now=()=>window.originalManagementDateNow()+300000;});
    await page.getByRole('button',{name:'Borrar cuenta',exact:true}).click();
    await page.getByText('El alias queda reservado;', {exact:false}).waitFor();
    check(await page.locator('#manage-submit').isDisabled(),'real challenge must require confirmation');
    await page.evaluate(()=>{Date.now=window.originalManagementDateNow;delete window.originalManagementDateNow;});
    await page.locator('#manage-cancel').click();
    // A malformed success must be explicit, fail closed and never expose
    // raw response text or another account's data.
    const preparePath='**/api/identity/admin/accounts/manage/prepare';
    await page.route(preparePath,route=>route.fulfill({status:200,contentType:'text/html',body:'<p>synthetic-private-output</p>'}));
    await ordinaryRow.getByRole('button',{name:'Gestionar cuenta '+targetName,exact:true}).click();
    await page.getByText('MGMT_JSON',{exact:false}).waitFor();
    check(await page.locator('#manage-actions').isHidden(),'invalid JSON enabled actions');
    check(!(await page.locator('#manage-status').textContent()).includes('synthetic-private-output'),'raw response leaked');
    await page.locator('#manage-cancel').click();
    await page.unroute(preparePath);
    await page.route(preparePath,route=>route.fulfill({status:200,contentType:'application/json',body:JSON.stringify({subject:target,name:'other-fixture',actions:['native-retire']})}));
    await ordinaryRow.getByRole('button',{name:'Gestionar cuenta '+targetName,exact:true}).click();
    await page.getByText('MGMT_TARGET',{exact:false}).waitFor();
    check(await page.locator('#manage-actions').isHidden(),'mismatched target enabled actions');
    await page.locator('#manage-cancel').click();
    await page.unroute(preparePath);
    let prepareCalls=0, executeCalls=0, executeStatus=401;
    await page.route('**/api/identity/admin/accounts/manage/prepare',async route=>{
      const body=route.request().postDataJSON();prepareCalls++;
      const actions=body.subject===target?['native-retire','native-suspend']:[];
      const result={subject:body.subject,name:body.subject===target?targetName:'admin_browser',state:'active',credentialVersion:1,sessionVersion:1,actions};
      if(body.action && actions.includes(body.action)){result.challenge='synthetic-one-time-challenge';result.expiresAt=new Date(Date.now()+60000).toISOString();}
      await route.fulfill({status:200,contentType:'application/json',body:JSON.stringify(result)});
    });
    await page.route('**/api/identity/admin/accounts/manage/execute',async route=>{
      const body=route.request().postDataJSON();executeCalls++;
      check(body.challenge==='synthetic-one-time-challenge' && body.confirmation===targetName && body.password==='synthetic-admin-step-up','execution must bind selected alias and challenge');
      await route.fulfill({status:executeStatus});
    });
    await protectedRow.getByRole('button',{name:'Gestionar cuenta admin_browser',exact:true}).click();
    await page.getByText('Esta cuenta está protegida o no admite cambios.').waitFor();
    check(await page.locator('#manage-actions').isHidden(),'protected account action shown');
    await page.locator('#manage-cancel').click();
    await ordinaryRow.getByRole('button',{name:'Gestionar cuenta '+targetName,exact:true}).click();
    await page.getByRole('button',{name:'Borrar cuenta',exact:true}).click();
    await page.getByText('El alias queda reservado;', {exact:false}).waitFor();
    check(await page.locator('#manage-submit').isDisabled(),'confirmation must start disabled');
    check((await page.locator('#manage-alias-label').textContent())==='Escribe «'+targetName+'» para confirmar','target alias not explicit');
    await page.locator('#manage-alias').fill('admin_browser');
    await page.locator('#manage-password').fill('synthetic-admin-step-up');
    check(await page.locator('#manage-submit').isDisabled(),'administrator alias accepted for another account');
    check((await page.locator('#manage-alias-hint').textContent()).includes('Escribe «'+targetName+'», no tu alias de administrador.'),'wrong alias has no corrective hint');
    await page.locator('#manage-alias').fill(targetName);
    check(await page.locator('#manage-submit').isEnabled(),'exact target and password did not enable confirmation');
    check((await page.locator('#manage-alias-hint').textContent()).startsWith('Alias correcto.'),'positive alias hint missing');
    await page.locator('#manage-cancel').click();
    check(executeCalls===0 && (await page.locator('#manage-password').inputValue())==='','cancel must not execute or retain password');
    await ordinaryRow.getByRole('button',{name:'Gestionar cuenta '+targetName,exact:true}).click();
    await page.getByRole('button',{name:'Borrar cuenta',exact:true}).click();
    await page.locator('#manage-alias').fill(targetName);
    await page.locator('#manage-password').fill('synthetic-admin-step-up');
    await page.locator('#manage-submit').click();
    await page.getByText('Sesión o contraseña no válida.',{exact:false}).waitFor();
    check(executeCalls===1 && (await page.locator('#manage-password').inputValue())==='','failed action leaves credential or retries');
    await page.locator('#manage-cancel').click();
    executeStatus=204;
    await ordinaryRow.getByRole('button',{name:'Gestionar cuenta '+targetName,exact:true}).click();
    await page.getByRole('button',{name:'Borrar cuenta',exact:true}).click();
    await page.locator('#manage-alias').fill(targetName);await page.locator('#manage-password').fill('synthetic-admin-step-up');
    await page.locator('#manage-submit').click();
    await page.getByText('Cambio aplicado a '+targetName+'.',{exact:true}).waitFor();
    check(executeCalls===2 && prepareCalls===7 && await page.locator('#manage-account').isHidden(),'confirmation did not close or was duplicated');
    check(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'management UI overflow');
    check(await page.locator('#account-list > li').count()===20,'first page is not bounded');
    await page.getByRole('button',{name:'Ver más cuentas'}).click();
    await page.waitForFunction(()=>document.querySelectorAll('#account-list > li').length===21);
    check(await page.getByRole('button',{name:'Ver más cuentas'}).isHidden(),'pagination did not finish');
    await Promise.all([page.waitForResponse(r=>r.url().endsWith('/api/identity/admin/accounts') && r.status()===200), page.getByRole('button',{name:'Actualizar'}).click()]);
    await page.waitForFunction(()=>document.querySelectorAll('#account-list > li').length===20);
    await page.getByRole('button',{name:'Cerrar sesión'}).click();
    await page.getByRole('heading',{name:'Acceso de administrador'}).waitFor();
    check(await page.locator('#observatory').isHidden(),'private presence still visible after logout');
    check(errors.length===0,'browser JavaScript errors');
    await context.close(); console.log(`${name}: admin login, account list, refresh and logout passed`);
  }
})().catch(error => { console.error(error);process.exitCode=1; }).finally(async()=>{if(browser)await browser.close();});
