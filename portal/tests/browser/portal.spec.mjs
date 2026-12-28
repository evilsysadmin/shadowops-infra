import { test, expect } from '@playwright/test';
import pngjs from 'pngjs';
const { PNG } = pngjs;

function assertVisibleWebGLContent(screenshot) {
  const png = PNG.sync.read(screenshot);
  let coloredSamples = 0;
  for (let y = Math.floor(png.height * .13); y < Math.floor(png.height * .87); y += 6) {
    for (let x = Math.floor(png.width * .08); x < Math.floor(png.width * .92); x += 6) {
      const i = (y * png.width + x) * 4;
      const rgb = [png.data[i], png.data[i + 1], png.data[i + 2]];
      if (Math.max(...rgb) >= 31 && Math.max(...rgb) - Math.min(...rgb) >= 14) coloredSamples++;
    }
  }
  // A clear WebGL canvas with the default dark background is NOT a 3D scene.
  expect(coloredSamples, 'Visible portal geometry / material color').toBeGreaterThan(18);
}

for (const width of [360, 390, 430, 1440]) {
  test(`viewport ${width}: catalog, screenshot and zero horizontal overflow`, async ({page}, testInfo) => {
    await page.setViewportSize({width, height: width < 500 ? 844 : 900});
    await page.emulateMedia({reducedMotion: 'reduce'});
    const shaderErrors=[];
    page.on('console', message => {
      if (message.type()==='error' && /shader|WebGLProgram|VALIDATE_STATUS/i.test(message.text())) shaderErrors.push(message.text());
    });
    await page.goto('/');
    await expect(page.getByRole('heading', {name: /Hay mundos que no deberían existir/})).toBeVisible();
    await expect(page.locator('.world-button')).toHaveCount(3);
    await page.locator('.stage-area').scrollIntoViewIfNeeded();
    await page.waitForFunction(() => {
      const state = document.querySelector('.stage')?.dataset.scene;
      return state === 'active' || state === 'unavailable';
    }, null, {timeout: 15000});
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(1);
    expect(shaderErrors, 'WebGL shader compiles cleanly').toEqual([]);
    if (await page.locator('.stage').getAttribute('data-scene') === 'active') {
      await expect(page.locator('.stage')).toHaveAttribute('data-gallery-frame','loaded',{timeout:15000});
      await expect(page.locator('.stage')).toHaveAttribute('data-celestial-vault','loaded',{timeout:15000});
      const budgets = await page.locator('.stage').evaluate(stage => ({
        calls: Number(stage.dataset.drawCalls), tris: Number(stage.dataset.triangles),
      }));
      expect(budgets.calls, '3D gallery bounded draw calls').toBeGreaterThan(0);
      expect(budgets.calls, '3D gallery bounded draw calls').toBeLessThan(86);
      expect(budgets.tris, '3D gallery bounded triangles').toBeLessThan(260000);
      await expect(page.locator('.stage')).toHaveAttribute('data-render-budget', width < 500 ? '30' : '45');
    }
    if (await page.locator('.stage').getAttribute('data-scene') === 'active') {
      if (width === 1440) {
        await expect(page.locator('.stage')).toHaveAttribute('data-art-asset','loaded',{timeout:15000});
        await expect(page.locator('.stage')).toHaveAttribute('data-world-relics','loaded',{timeout:15000});
      }
      else {
        await expect(page.locator('.stage')).toHaveAttribute('data-art-asset','skipped-mobile');
        await expect(page.locator('.stage')).toHaveAttribute('data-world-relics','skipped-mobile');
      }
      const canvasScreenshot = await page.locator('.stage canvas').screenshot({animations:'disabled'});
      assertVisibleWebGLContent(canvasScreenshot);
    }
    await testInfo.attach(`shadowops-${width}-scene`, {
      body: await page.screenshot({fullPage: true, animations:'disabled'}),
      contentType: 'image/png',
    });
    await page.getByRole('button', {name: /Star Adventures/}).click();
    await expect(page.locator('.detail-title')).toHaveText('Star Adventures');
    await expect(page.getByText('EN DESARROLLO')).toBeVisible();
    if (await page.locator('.stage').getAttribute('data-scene') === 'active') {
      const selected = await page.locator('.stage').evaluate(stage => ({
        world: stage.dataset.focusWorld,
        blend: Number(stage.dataset.focusBlend),
      }));
      expect(selected.world).toBe('star');
      expect(selected.blend, 'Reduced motion focus applies immediately').toBeGreaterThan(.95);
    }
    await expect(page.locator('a.enter-link')).toHaveCount(0);
    await page.getByRole('button', {name: /Chess Studio/}).click();
    await expect(page.locator('a.enter-link')).toHaveCount(0);
    await expect(page.locator('.world-button.active')).toHaveCount(1);
    await expect(page.locator('.world-button.active')).toHaveAttribute('aria-pressed', 'true');
  });
}

test('no WebGL: links and keyboard selection still work, scene stays optional', async ({page}, testInfo) => {
  await page.addInitScript(() => {
    Object.defineProperty(window, 'WebGLRenderingContext', {value: undefined, configurable: true});
  });
  await page.goto('/');
  const stage = page.locator('.stage');
  await stage.scrollIntoViewIfNeeded();
  await expect(stage).toHaveAttribute('data-scene', 'unavailable');
  await expect(page.locator('.fallback')).toBeVisible();
  await expect(page.locator('.stage-footer')).toHaveText('El catálogo funciona también sin 3D');
  const star = page.getByRole('button', {name: /Star Adventures/});
  await star.focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('.detail-title')).toHaveText('Star Adventures');
  await expect(page.locator('a.enter-link')).toHaveCount(0);
  const chronicles = page.getByRole('button', {name: /Chronicles/});
  await chronicles.focus();
  await page.keyboard.press('Space');
  await expect(page.locator('.detail-title')).toHaveText('Chronicles');
  await expect(page.locator('a.enter-link')).toHaveCount(0);
  await testInfo.attach('shadowops-without-webgl', {
    body: await page.screenshot({fullPage:true, animations:'disabled'}),
    contentType: 'image/png',
  });
});

test('catalog is usable before heavy 3D module loads', async ({page}) => {
  await page.route('**/src/world.js', async route => {
    // Deliberately fail the GPU module, without interfering with the catalog.
    await route.abort();
  });
  await page.goto('/');
  await page.getByRole('button', {name: /Chronicles/}).click();
  await expect(page.locator('.detail-title')).toHaveText('Chronicles');
  await expect(page.locator('a.enter-link')).toHaveCount(0);
  await page.locator('.stage-area').scrollIntoViewIfNeeded();
  await expect(page.locator('.stage')).toHaveAttribute('data-scene', 'unavailable');
});


test('gallery GLB fetch failure restores existing masonry without blocking navigation', async ({page})=>{
  await page.emulateMedia({reducedMotion:'reduce'});
  await page.route('**/art/gallery-frame-*.glb', route=>route.abort());
  await page.goto('/');
  await page.locator('.stage-area').scrollIntoViewIfNeeded();
  await expect(page.locator('.stage')).toHaveAttribute('data-scene','active',{timeout:15000});
  await expect(page.locator('.stage')).toHaveAttribute('data-gallery-frame','fallback',{timeout:15000});
  await page.getByRole('button',{name:/Chronicles/}).click();
  await expect(page.locator('.detail-title')).toHaveText('Chronicles');
  await expect(page.locator('a.enter-link')).toHaveCount(0);
});


test('Blender vault GLB failure preserves functional world navigation',async({page})=>{
  await page.emulateMedia({reducedMotion:'reduce'});
  await page.route('**/art/celestial-vault-*.glb',route=>route.abort());
  await page.goto('/');
  await page.locator('.stage-area').scrollIntoViewIfNeeded();
  await expect(page.locator('.stage')).toHaveAttribute('data-scene','active',{timeout:15000});
  await expect(page.locator('.stage')).toHaveAttribute('data-celestial-vault','fallback',{timeout:15000});
  await page.getByRole('button',{name:/Chronicles/}).click();
  await expect(page.locator('.detail-title')).toHaveText('Chronicles');
  await expect(page.locator('a.enter-link')).toHaveCount(0);
});

test('both deployed hosts link only to their own world environments, even without WebGL', async ({page}) => {
  await page.setViewportSize({width: 360, height: 780});
  // Serve the local Vite build under the two real portal origins without
  // contacting live Cloudflare. The browser sees the actual hostname.
  for (const [portalHost,expected,starLaunchable] of [
    ['staging.shadowops.dpdns.org', {
      chess: 'https://staging.chess-studio.shadowops.dpdns.org/',
      chronicles: 'https://staging.chronicles.shadowops.dpdns.org/?shadowops=central',
      star: 'https://staging.staradvs.shadowops.dpdns.org/',
      tactics: 'https://staging.tactics.shadowops.dpdns.org/?shadowops=central',
    }, true],
    ['shadowops.dpdns.org', {
      chess: 'https://chess-studio.shadowops.dpdns.org/',
      chronicles: 'https://chronicles.shadowops.dpdns.org/',
      star: null,
    }, false],
  ]) {
    await page.route(`https://${portalHost}/**`, async route => {
      const original = new URL(route.request().url());
      const local = 'http://127.0.0.1:4173' + original.pathname + original.search;
      await route.fulfill({response:await route.fetch({url:local})});
    });
    await page.addInitScript(() => {
      Object.defineProperty(window, 'WebGLRenderingContext', {
        value: undefined, configurable: true,
      });
    });
    await page.goto(`https://${portalHost}/`);
    await expect.poll(() => page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth
    )).toBeLessThanOrEqual(1);
    if (starLaunchable) {
      await expect(page.locator('.mobile-environment')).toBeVisible();
      await expect(page.locator('.mobile-environment')).toHaveText('STAGING');
      await expect(page.locator('.shell')).toHaveAttribute('data-environment','staging');
    } else {
      await expect(page.locator('.mobile-environment')).toHaveCount(0);
      await expect(page.locator('.shell')).toHaveAttribute('data-environment','production');
    }
    if (starLaunchable) {
      await expect(page.locator('.library-card')).toHaveCount(10);
      await expect(page.locator('a.library-play')).toHaveCount(10);
      for (const [id,destination] of Object.entries(expected)) {
        await expect(page.locator(`.library-card[data-game="${id}"] a.library-play`)).toHaveAttribute('href',destination);
      }
      await expect(page.locator('.stage')).toHaveCount(0);
      await expect(page.locator('.header-aside')).toHaveText('STAGING · ENTORNO DE PRUEBAS');
      await page.unrouteAll();
      continue;
    }
    for (const [id,destination] of Object.entries(expected)) {
      await page.locator(`.world-button[data-world="${id}"]`).click();
      if (destination) {
        await expect(page.locator('a.enter-link')).toHaveAttribute('href', destination);
        await expect(page.locator('a.enter-link')).toHaveAttribute('aria-label',
          `Abrir ${id === 'chess' ? 'Chess Studio' : id === 'chronicles' ? 'Chronicles' : 'Star Adventures'} en producción`);
        await expect(page.locator('a.enter-link')).toHaveText('Visitar mundo ↗');
      } else {
        await expect(page.locator('a.enter-link')).toHaveCount(0);
        await expect(page.locator('.unavailable')).toHaveText('EN DESARROLLO');
      }
    }
    await page.unrouteAll();
  }
});

test('WebGL sleeps offscreen and resumes without losing the selected world', async ({page}) => {
  await page.setViewportSize({width: 390, height: 600});
  await page.emulateMedia({reducedMotion: 'no-preference'});
  await page.goto('/');
  await page.getByRole('button', {name: /Chronicles/}).click();
  const stage = page.locator('.stage');
  await page.locator('.stage-area').scrollIntoViewIfNeeded();
  await expect(stage).toHaveAttribute('data-scene', 'active', {timeout: 15000});
  await expect(stage).toHaveAttribute('data-render-state', 'running', {timeout: 15000});
  await expect(stage).toHaveAttribute('data-focus-world', 'chronicles');

  await page.evaluate(() => window.scrollTo(0, 0));
  await expect(stage).toHaveAttribute('data-render-state', 'offscreen', {timeout: 10000});

  await page.locator('.stage-area').scrollIntoViewIfNeeded();
  await expect(stage).toHaveAttribute('data-render-state', 'running', {timeout: 10000});
  await expect(stage).toHaveAttribute('data-focus-world', 'chronicles');
  await expect(page.locator('.detail-title')).toHaveText('Chronicles');
});

test('pointer and keyboard gateway previews animate only the 3D focus, not selection', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.emulateMedia({reducedMotion: 'reduce'});
  await page.goto('/');
  const stage = page.locator('.stage');
  await page.locator('.stage-area').scrollIntoViewIfNeeded();
  await expect(stage).toHaveAttribute('data-scene', 'active', {timeout: 15000});
  await expect(stage).toHaveAttribute('data-focus-world', 'chess');

  const chess = page.getByRole('button', {name: /Chess Studio/});
  const chronicles = page.getByRole('button', {name: /Chronicles/});
  const star = page.getByRole('button', {name: /Star Adventures/});

  await chronicles.hover();
  await expect(stage).toHaveAttribute('data-focus-world', 'chronicles');
  await expect(page.locator('.detail-title')).toHaveText('Chess Studio');
  await expect(chess).toHaveAttribute('aria-pressed', 'true');
  await expect(chronicles).toHaveAttribute('aria-pressed', 'false');

  await page.locator('.headline').hover();
  await expect(stage).toHaveAttribute('data-focus-world', 'chess');

  await star.focus();
  await expect(stage).toHaveAttribute('data-focus-world', 'star');
  await expect(page.locator('.detail-title')).toHaveText('Chess Studio');
  await expect(star).toHaveAttribute('aria-pressed', 'false');

  // Mouse is the latest intentional preview, even if keyboard focus remains
  // on another world. Leaving restores that still-focused keyboard gateway.
  await chronicles.hover();
  await expect(stage).toHaveAttribute('data-focus-world', 'chronicles');
  await expect(page.locator('.detail-title')).toHaveText('Chess Studio');
  await expect(star).toHaveAttribute('aria-pressed', 'false');
  await page.locator('.headline').hover();
  await expect(stage).toHaveAttribute('data-focus-world', 'star');

  // A direct scene action can activate a new door while keyboard focus
  // remains on a different catalog button. Committing selection must win.
  await chronicles.evaluate(button => button.click());
  await expect(stage).toHaveAttribute('data-focus-world', 'chronicles');
  await expect(page.locator('.detail-title')).toHaveText('Chronicles');
  await expect(chronicles).toHaveAttribute('aria-pressed', 'true');

  await page.locator('.brand').focus();
  await expect(stage).toHaveAttribute('data-focus-world', 'chronicles');

  await chronicles.click();
  await expect(stage).toHaveAttribute('data-focus-world', 'chronicles');
  await expect(page.locator('.detail-title')).toHaveText('Chronicles');
  await expect(chronicles).toHaveAttribute('aria-pressed', 'true');
});

test('direct 3D portal hover previews without selection, restores keyboard focus and ignores drag', async ({page}) => {
  await page.setViewportSize({width:1440, height:900});
  await page.emulateMedia({reducedMotion:'reduce'});
  await page.goto('/');
  const stage=page.locator('.stage');
  const canvas=stage.locator('canvas');
  await page.locator('.stage-area').scrollIntoViewIfNeeded();
  await expect(stage).toHaveAttribute('data-scene','active',{timeout:15000});
  await expect(stage).toHaveAttribute('data-hover-world','none');
  // Test the actual public canvas with mouse coordinates, not internal Three
  // scene objects or implementation-only raycaster hooks.
  async function hoverGateway(id) {
    await canvas.scrollIntoViewIfNeeded();
    const box=await canvas.boundingBox();
    expect(box).toBeTruthy();
    for (const fy of [.5,.45,.55,.4,.6,.35,.65]) {
      for (const fx of [.24,.5,.76,.19,.31,.69,.81]) {
        await page.mouse.move(box.x+box.width*fx,box.y+box.height*fy);
        if (await stage.getAttribute('data-hover-world')===id) return;
      }
    }
    throw new Error('No visible raycast target for '+id);
  }

  await hoverGateway('chronicles');
  await expect(stage).toHaveAttribute('data-focus-world','chronicles');
  await expect(page.locator('.stage-footer')).toHaveText('Chronicles · Clic para explorar');
  await expect(page.locator('.stage-footer')).toHaveAttribute('data-preview-world','chronicles');
  await expect(page.locator('.detail-title')).toHaveText('Chess Studio');
  await expect(page.locator('.world-button[data-world="chess"]')).toHaveAttribute('aria-pressed','true');
  await page.mouse.move(2,2);
  await expect(stage).toHaveAttribute('data-hover-world','none');
  await expect(page.locator('.stage-footer')).toHaveText('Toca un portal · Arrastra para mirar');
  await expect(page.locator('.stage-footer')).toHaveAttribute('data-preview-world','none');
  await expect(stage).toHaveAttribute('data-focus-world','chess');

  // The canvas hover wins while present; leaving restores focused catalog.
  await page.getByRole('button',{name:/Star Adventures/}).focus();
  await expect(stage).toHaveAttribute('data-focus-world','star');
  await hoverGateway('chronicles');
  await expect(stage).toHaveAttribute('data-focus-world','chronicles');
  await page.mouse.move(2,2);
  await expect(stage).toHaveAttribute('data-focus-world','star');
  await page.locator('.brand').focus();
  await expect(stage).toHaveAttribute('data-focus-world','chess');

  await hoverGateway('star');
  const box=await canvas.boundingBox();
  expect(box).toBeTruthy();
  await page.mouse.down();
  await page.mouse.move(box.x+box.width*.51,box.y+box.height*.47);
  await expect(stage).toHaveAttribute('data-hover-world','none');
  await page.mouse.up();
  await expect(page.locator('.detail-title')).toHaveText('Chess Studio');

  await hoverGateway('chronicles');
  await page.mouse.down();
  await page.mouse.up();
  await expect(page.locator('.detail-title')).toHaveText('Chronicles');
  await expect(page.locator('.world-button[data-world="chronicles"]')).toHaveAttribute('aria-pressed','true');
  await page.mouse.move(2,2);
  await expect(stage).toHaveAttribute('data-focus-world','chronicles');
});

async function findGatewayPoint(page,id) {
  const stage=page.locator('.stage');
  const canvas=stage.locator('canvas');
  await canvas.scrollIntoViewIfNeeded();
  const rect=await canvas.boundingBox();
  expect(rect).toBeTruthy();
  for(const fy of [.5,.45,.55,.4,.6,.35,.65]){
    for(const fx of [.5,.24,.76,.19,.31,.69,.81]){
      const x=rect.x+rect.width*fx,y=rect.y+rect.height*fy;
      await page.mouse.move(x,y);
      if(await stage.getAttribute('data-hover-world')===id) return {x,y};
    }
  }
  throw new Error('Cannot locate the '+id+' glass pane in the real canvas');
}

test('right click does not select a 3D world, primary click still does',async({page})=>{
  await page.setViewportSize({width:1440,height:900});
  await page.emulateMedia({reducedMotion:'reduce'});
  await page.goto('/');
  const stage=page.locator('.stage');
  await stage.scrollIntoViewIfNeeded();
  await expect(stage).toHaveAttribute('data-scene','active',{timeout:15000});
  const point=await findGatewayPoint(page,'chronicles');

  await page.mouse.click(point.x,point.y,{button:'right'});
  await expect(page.locator('.detail-title')).toHaveText('Chess Studio');
  await expect(page.locator('.world-button[data-world="chronicles"]')).toHaveAttribute('aria-pressed','false');

  await page.mouse.click(point.x,point.y,{button:'left'});
  await expect(page.locator('.detail-title')).toHaveText('Chronicles');
  await expect(page.locator('.world-button[data-world="chronicles"]')).toHaveAttribute('aria-pressed','true');
});

test.describe('touch-only pointer activation',()=>{
  test.use({hasTouch:true,viewport:{width:390,height:844}});
  test('second-finger events cannot select and actual touchscreen tap still selects',async({page})=>{
    await page.emulateMedia({reducedMotion:'reduce'});
    await page.goto('/');
    const stage=page.locator('.stage');
    await stage.scrollIntoViewIfNeeded();
    await expect(stage).toHaveAttribute('data-scene','active',{timeout:15000});
    const point=await findGatewayPoint(page,'chronicles');
    await page.mouse.move(2,2);
    await expect(stage).toHaveAttribute('data-hover-world','none');

    // Mimic an extraneous secondary touch pointer on the actual canvas.
    const canvas=stage.locator('canvas');
    const secondary={pointerType:'touch',isPrimary:false,pointerId:77,button:0,
      clientX:point.x,clientY:point.y};
    await canvas.dispatchEvent('pointerdown',secondary);
    await canvas.dispatchEvent('pointerup',secondary);
    await expect(page.locator('.detail-title')).toHaveText('Chess Studio');
    await expect(stage).toHaveAttribute('data-hover-world','none');

    // A trusted touch sequence is still the normal way to select on mobile.
    await page.touchscreen.tap(point.x,point.y);
    await expect(page.locator('.detail-title')).toHaveText('Chronicles');
    await expect(page.locator('.world-button[data-world="chronicles"]')).toHaveAttribute('aria-pressed','true');
    await expect(stage).toHaveAttribute('data-hover-world','none');
  });
});

test('a tiny press crossing the glass edge does not activate a different target',async({page})=>{
  await page.setViewportSize({width:1440,height:900});
  await page.emulateMedia({reducedMotion:'reduce'});
  await page.goto('/');
  const stage=page.locator('.stage');
  await stage.scrollIntoViewIfNeeded();
  await expect(stage).toHaveAttribute('data-scene','active',{timeout:15000});
  // Keep the camera steady at the Chronicles focus while probing its edge.
  await page.getByRole('button',{name:/Chronicles/}).focus();
  await expect(page.locator('.detail-title')).toHaveText('Chess Studio');
  const pane=await findGatewayPoint(page,'chronicles');
  const rect=await stage.locator('canvas').boundingBox();
  expect(rect).toBeTruthy();

  let edge=null;
  for(const dir of [1,-1]){
    const limit=Math.min(240,Math.floor(dir>0 ? rect.x+rect.width-pane.x-3 : pane.x-rect.x-3));
    let upper=null;
    for(let distance=12;distance<=limit;distance+=12){
      await page.mouse.move(pane.x+dir*distance,pane.y);
      if(await stage.getAttribute('data-hover-world')!=='chronicles'){
        upper=distance;
        break;
      }
    }
    if(upper===null)continue;
    let lower=upper-12;
    while(upper-lower>1){
      const midpoint=Math.floor((lower+upper)/2);
      await page.mouse.move(pane.x+dir*midpoint,pane.y);
      if(await stage.getAttribute('data-hover-world')==='chronicles')lower=midpoint;
      else upper=midpoint;
    }
    const inside={x:pane.x+dir*lower,y:pane.y};
    const outside={x:pane.x+dir*upper,y:pane.y};
    await page.mouse.move(inside.x,inside.y);
    if(await stage.getAttribute('data-hover-world')!=='chronicles')continue;
    await page.mouse.move(outside.x,outside.y);
    if(await stage.getAttribute('data-hover-world')==='chronicles')continue;
    edge={inside,outside};
    break;
  }
  expect(edge,'find a stable 1-pixel boundary on the actual gateway').not.toBeNull();
  await page.mouse.move(edge.outside.x,edge.outside.y);
  await page.mouse.down();
  await page.mouse.move(edge.inside.x,edge.inside.y);
  await page.mouse.up();
  await expect(page.locator('.detail-title')).toHaveText('Chess Studio');
  await expect(page.locator('.world-button[data-world="chess"]')).toHaveAttribute('aria-pressed','true');

  // A genuine click which starts and ends on the glass still selects.
  await page.mouse.click(pane.x,pane.y);
  await expect(page.locator('.detail-title')).toHaveText('Chronicles');
  await expect(page.locator('.world-button[data-world="chronicles"]')).toHaveAttribute('aria-pressed','true');
});

for (const width of [390, 1440]) {
  test(`render evidence ${width}px: opt-in CPU submission and WebGL resource counts`, async ({page}, testInfo) => {
    // Hosted software WebGL can take ~750ms per full desktop frame: collecting
    // the required real samples plus scene startup exceeded Playwright's 30s
    // default on PR #255 twice. Keep every sample/assertion; adjust time only.
    if(width===1440)test.setTimeout(90_000);
    await page.setViewportSize({width,height:width < 500 ? 844 : 900});
    await page.emulateMedia({reducedMotion:'no-preference'});
    await page.goto('/?portal_perf=1');
    const stage=page.locator('.stage');
    await stage.scrollIntoViewIfNeeded();
    await expect(stage).toHaveAttribute('data-scene','active',{timeout:15000});
    await expect(stage).toHaveAttribute('data-gallery-frame','loaded',{timeout:15000});
    await expect(stage).toHaveAttribute('data-celestial-vault','loaded',{timeout:15000});
    await expect.poll(async()=>stage.evaluate(el=>el.portalPerfSnapshot?.().samples ?? 0),
      {timeout:15000}).toBeGreaterThan(24);
    const measurements=await stage.evaluate(el=>el.portalPerfSnapshot());
    expect(measurements.kind).toBe('cpu-submission-and-optional-webgl2-gpu-timer');
    const gpu=measurements.gpuTimeMs;
    // Headless / software WebGL may not expose the optional timer extension.
    // Real GPU samples are asynchronous and valid only when not disjoint.
    expect(['unsupported','collecting','available','context-lost']).toContain(gpu.status);
    expect(gpu.samples).toBeGreaterThanOrEqual(0);
    expect(gpu.samples).toBeLessThanOrEqual(120);
    expect(gpu.disjointEvents).toBeGreaterThanOrEqual(0);
    expect(gpu.skippedQueries).toBeGreaterThanOrEqual(0);
    if (gpu.status === 'available') {
      expect(Number.isFinite(gpu.medianMs)).toBe(true);
      expect(Number.isFinite(gpu.p95Ms)).toBe(true);
      expect(gpu.medianMs).toBeGreaterThanOrEqual(0);
      expect(gpu.p95Ms).toBeGreaterThanOrEqual(gpu.medianMs);
    } else {
      expect(gpu.medianMs).toBeNull();
      expect(gpu.p95Ms).toBeNull();
    }
    expect(measurements.samples).toBeGreaterThan(24);
    expect(measurements.samples).toBeLessThanOrEqual(120);
    expect(measurements.viewport.width).toBe(width);
    expect(measurements.canvas.pixelRatio).toBeLessThanOrEqual(width < 500 ? 1.15 : 1.6);
    expect(measurements.canvas.width*measurements.canvas.height).toBeGreaterThan(0);
    expect(measurements.rendererCounters.drawCalls).toBeGreaterThan(0);
    expect(measurements.rendererCounters.drawCalls).toBeLessThan(86);
    expect(measurements.rendererCounters.triangles).toBeLessThan(260000);
    expect(measurements.rendererCounters.geometries).toBeGreaterThan(0);
    expect(measurements.rendererCounters.textures).toBeGreaterThan(0);
    for(const metric of [measurements.cpuSubmissionMs,measurements.drawnFrameIntervalMs]){
      expect(Number.isFinite(metric.median)).toBe(true);
      expect(Number.isFinite(metric.p95)).toBe(true);
      expect(metric.median).toBeGreaterThanOrEqual(0);
      expect(metric.p95).toBeGreaterThanOrEqual(metric.median);
    }
    // Attach evidence, never invent a pass/fail threshold for CPU render time
    // on shared CI hardware. Physical GPU timing remains a separate gate.
    await testInfo.attach(`shadowops-render-evidence-${width}.json`,{
      body:JSON.stringify({...measurements,provenance:'headless Chromium CI, not a physical GPU certificate'},null,2),
      contentType:'application/json',
    });
    console.log('ShadowOps render evidence '+width+'px: '+JSON.stringify(measurements));
  });
}

test('normal catalog does not enable render timing instrumentation',async({page})=>{
  await page.goto('/');
  const stage=page.locator('.stage');
  await stage.scrollIntoViewIfNeeded();
  await expect(stage).toHaveAttribute('data-scene','active',{timeout:15000});
  expect(await stage.evaluate(el=>typeof el.portalPerfSnapshot)).toBe('undefined');
});

for (const width of [360,390,430,1440]) {
  test(`staging library ${width}: ten direct links, no scroll overflow or WebGL`, async ({page},testInfo)=>{
    await page.setViewportSize({width,height:900});
    await page.emulateMedia({reducedMotion:'reduce'});
    await page.route('https://staging.shadowops.dpdns.org/**',async route=>{
      const u=new URL(route.request().url());
      await route.fulfill({response:await route.fetch({url:'http://127.0.0.1:4173'+u.pathname+u.search})});
    });
    await page.goto('https://staging.shadowops.dpdns.org/');
    await expect(page.getByRole('heading',{name:'Todos los juegos'})).toBeVisible();
    await expect(page.locator('.library-card')).toHaveCount(10);
    await expect(page.locator('a.library-play')).toHaveCount(10);
    await expect(page.locator('.library-card[data-game="tactics"] a')).toHaveAttribute('href','https://staging.tactics.shadowops.dpdns.org/?shadowops=central');
    await expect(page.locator('.library-card[data-game="black-protocol"] a')).toHaveAttribute('href','https://staging.blackprotocol.shadowops.dpdns.org/');
    await expect(page.locator('canvas')).toHaveCount(0);
    await expect(page.locator('.library-cover')).toHaveCount(10);
    for (const id of ['chess','chronicles','star','tactical','football','pawn','billiards','bridge','tactics','black-protocol']) {
      const cover=page.locator(`.library-card[data-game="${id}"] .library-cover`);
      await cover.scrollIntoViewIfNeeded();
      await expect.poll(()=>cover.evaluate(img=>img.complete && img.naturalWidth===960)).toBe(true);
      expect(new URL(await cover.getAttribute('src'),page.url()).hostname).toBe('staging.shadowops.dpdns.org');
      await expect(cover).toHaveAttribute('alt','');
      await expect(cover).toHaveAttribute('loading',id==='chess'?'eager':'lazy');
    }
    await page.evaluate(()=>window.scrollTo(0,0));
    const search = page.getByRole('searchbox',{name:'Buscar un juego'});
    await search.fill('futbol');
    await expect(page.locator('.library-card:visible')).toHaveCount(1);
    await expect(page.locator('.library-card[data-game="football"]')).toBeVisible();
    await expect(page.locator('.library-cover:visible')).toHaveCount(1);
    await search.fill('no existe');
    await expect(page.getByText('No hay juegos con esos filtros. Prueba otra búsqueda o género.')).toBeVisible();
    await search.clear();
    await page.getByLabel('Explorar por género').selectOption('DEPORTE');
    await expect(page.locator('.library-card:visible')).toHaveCount(2);
    await page.getByLabel('Explorar por género').selectOption('');
    await expect(page.locator('.library-card:visible')).toHaveCount(10);
    expect(await page.locator('a.library-play').evaluateAll(links=>links.map(a=>a.href))).toEqual([
      'https://staging.chess-studio.shadowops.dpdns.org/',
      'https://staging.chronicles.shadowops.dpdns.org/?shadowops=central',
      'https://staging.staradvs.shadowops.dpdns.org/',
      'https://staging.tactical.shadowops.dpdns.org/',
      'https://staging.football.shadowops.dpdns.org/',
      'https://staging.pawnaction.shadowops.dpdns.org/',
      'https://staging.snooker.shadowops.dpdns.org/',
      'https://staging.bridgesquad.shadowops.dpdns.org/',
      'https://staging.tactics.shadowops.dpdns.org/?shadowops=central',
      'https://staging.blackprotocol.shadowops.dpdns.org/',
    ]);
    await expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth-window.innerWidth)).toBeLessThanOrEqual(1);
    await testInfo.attach('staging-library-'+width,{body:await page.screenshot({fullPage:true}),contentType:'image/png'});
    // Check the real navigation URL, not just the rendered href. The receiver
    // owns the silent token exchange; this fixture does not simulate auth.
    await page.route('https://staging.chronicles.shadowops.dpdns.org/**', route=>{
      expect(new URL(route.request().url()).search).toBe('?shadowops=central');
      return route.fulfill({body:'Chronicles central entry'});
    });
    await page.getByRole('link',{name:'Jugar a Chronicles of Matthias en staging'}).click();
    await expect(page).toHaveURL('https://staging.chronicles.shadowops.dpdns.org/?shadowops=central');
    await page.goBack();
    await expect(page.getByRole('heading',{name:'Todos los juegos'})).toBeVisible();
    await page.route('https://staging.tactics.shadowops.dpdns.org/**', route=>{
      expect(new URL(route.request().url()).search).toBe('?shadowops=central');
      return route.fulfill({body:'Tactics central entry'});
    });
    await page.getByRole('link',{name:'Jugar a Tactics of Matthias en staging'}).click();
    await expect(page).toHaveURL('https://staging.tactics.shadowops.dpdns.org/?shadowops=central');
    await page.goBack();
    await expect(page.getByRole('heading',{name:'Todos los juegos'})).toBeVisible();
    // Verify a native play link navigates on one activation, intercepting the target.
    await page.route('https://staging.pawnaction.shadowops.dpdns.org/',route=>route.fulfill({body:'Pawn destination'}));
    await page.getByRole('link',{name:'Jugar a Pawn Action en staging'}).click();
    await expect(page).toHaveURL('https://staging.pawnaction.shadowops.dpdns.org/');
  });
}

test('staging catalogue detects a new protected release without navigation and reloads only on demand',async({page})=>{
  await page.setViewportSize({width:390,height:844});
  await page.clock.install();
  let published=null,documents=0,probes=0;
  await page.route('https://staging.shadowops.dpdns.org/**',async route=>{
    const u=new URL(route.request().url());
    if(u.pathname==='/')documents++;
    if(u.pathname==='/release.json'){
      probes++;
      return route.fulfill({status:published?200:503,contentType:'application/json',
        body:JSON.stringify({build:published,environment:'staging',authentication:{provider:'shadowops-id',audience:'universe-portal',required:true}})});
    }
    await route.fulfill({response:await route.fetch({url:'http://127.0.0.1:4173'+u.pathname+u.search})});
  });
  await page.goto('https://staging.shadowops.dpdns.org/');
  await expect(page.getByRole('heading',{name:'Todos los juegos'})).toBeVisible();
  const running=await page.locator('html').getAttribute('data-source-sha');
  expect(running).toMatch(/^[a-f0-9]{40}$/);
  const notice=page.locator('.portal-release-notice');
  await expect.poll(()=>probes).toBe(1);
  await expect(page.locator("html")).toHaveAttribute("data-release-check","unavailable");
  await expect(notice).toBeHidden();
  published=running==='b'.repeat(40)?'c'.repeat(40):'b'.repeat(40);
  await page.clock.fastForward(120001);
  await expect(notice).toBeVisible();
  await expect(notice.getByText('Nueva versión disponible')).toBeVisible();
  expect(documents).toBe(1);
  await expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth-window.innerWidth)).toBeLessThanOrEqual(1);
  await notice.getByRole('button',{name:'Más tarde'}).click();
  await expect(notice).toBeHidden();
  await page.clock.fastForward(120001);
  await expect.poll(()=>probes).toBe(3);
  await expect(page.locator("html")).toHaveAttribute("data-release-check","newer");
  await expect(notice).toBeHidden();
  published=published==='d'.repeat(40)?'e'.repeat(40):'d'.repeat(40);
  await page.clock.fastForward(120001);
  await expect(notice).toBeVisible();
  expect(documents).toBe(1);
  published=running;
  await Promise.all([page.waitForNavigation(),notice.getByRole('button',{name:'Actualizar'}).click()]);
  await expect(page.getByRole('heading',{name:'Todos los juegos'})).toBeVisible();
  await expect(notice).toBeHidden();
  expect(documents).toBe(2);
});
