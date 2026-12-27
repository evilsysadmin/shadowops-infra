#!/usr/bin/env python3
"""Synthetic, network-isolated Chromium proof of the staging-only update notice."""
import hashlib
import json
from pathlib import Path
from playwright.sync_api import sync_playwright

ORIGIN = 'https://staging.bridgesquad.shadowops.dpdns.org'
CURRENT = 'a' * 40
NEXT = 'b' * 40
SCRIPT = Path(__file__).resolve().parents[1] / 'assets/bridge-staging/player-release-notice.js'


def verify(browser, width, height, scenario):
    page = browser.new_page(viewport={'width': width, 'height': height})
    page.clock.install()
    entries = [{'id':'known','kind':'new','text':'Ya instalado'}] + [
        {'id':f'new-{n}','kind':'improvement','text':f'Novedad {n}'} for n in range(1,5)]
    note_bytes = json.dumps({'schema':1,'source_sha':NEXT,'entries':entries},ensure_ascii=False).encode()
    manifest = {'game':'matthias-bridge-squad','source_commit':CURRENT if scenario=='current' else NEXT,'environment':'staging',
                'host':'staging.bridgesquad.shadowops.dpdns.org','authentication':{'provider':'shadowops-id','audience':'bridgesquad','required':True},
                'player_notes':{'bytes':len(note_bytes),'sha256':hashlib.sha256(note_bytes).hexdigest()}}
    calls=[]
    def respond(route):
        url=route.request.url; calls.append(url)
        if url==ORIGIN+'/':
            route.fulfill(status=200,content_type='text/html; charset=utf-8',body=f'<!doctype html><meta charset="utf-8"><body><main>Fixture</main><script defer charset="utf-8" src="/player-release-notice.js" data-source-sha="{CURRENT}" data-note-ids="known"></script></body>')
        elif url==ORIGIN+'/player-release-notice.js':
            route.fulfill(status=200,content_type='text/javascript; charset=utf-8',body=SCRIPT.read_bytes())
        elif url==ORIGIN+'/release.json':
            route.fulfill(status=401 if scenario=='unauthorized' else 200,content_type='application/json',body=json.dumps(manifest))
        elif url==ORIGIN+'/release-notes.json':
            route.fulfill(status=200,content_type='application/json',body=note_bytes if scenario!='corrupt' else b'{}')
        else: route.abort()
    page.route('**/*',respond)
    page.goto(ORIGIN+'/')
    page.clock.fast_forward(11000)
    if scenario in ('current','unauthorized'):
        page.wait_for_timeout(250)
        assert page.get_by_role('button',name='Actualizar').count()==0
        assert ORIGIN+'/release-notes.json' not in calls
    else:
        button=page.get_by_role('button',name='Actualizar'); button.wait_for()
        assert page.get_by_text('Ya instalado').count()==0
        if scenario=='valid':
            assert page.get_by_text('Novedad 1').is_visible()
            assert not page.get_by_text('Novedad 4').is_visible()
            disclosure = page.locator('details > summary')
            assert disclosure.count() == 1, 'Expected exactly one overflow disclosure'
            assert disclosure.inner_text() == 'Más novedades'
            disclosure.click()
            assert page.get_by_text('Novedad 4').is_visible()
        else: assert page.get_by_text('Novedad 1').count()==0
        r=button.bounding_box(); assert r and r['x']>=0 and r['y']>=0 and r['x']+r['width']<=width and r['y']+r['height']<=height
        page.on('dialog',lambda d:d.dismiss())
        button.click(); assert page.url==ORIGIN+'/'
        page.get_by_role('button',name='Ahora no').click()
        assert button.count()==0
        page.clock.fast_forward(62000); assert button.count()==0
        assert calls.count(ORIGIN+'/')==1
    page.close()


if __name__=='__main__':
    with sync_playwright() as p:
        browser=p.chromium.launch()
        for width,height,scenario in [(1440,900,'valid'),(390,844,'valid'),(730,280,'valid'),(390,844,'corrupt'),(390,844,'current'),(390,844,'unauthorized')]:
            verify(browser,width,height,scenario)
            print(f'BRIDGE_NOTES_BROWSER_OK {width}x{height} {scenario}',flush=True)
        browser.close()
