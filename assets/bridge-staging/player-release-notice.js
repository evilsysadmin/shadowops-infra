(() => {
  'use strict';
  const config = document.currentScript?.dataset;
  const shaPattern = /^[0-9a-f]{40}$/;
  const idPattern = /^[a-z0-9][a-z0-9-]{0,63}$/;
  const current = config?.sourceSha;
  if (location.origin !== 'https://staging.bridgesquad.shadowops.dpdns.org' || !shaPattern.test(current || '')) return;
  const known = new Set((config.noteIds || '').split(',').filter(id => idPattern.test(id)));
  let busy = false, announced = '', snoozeUntil = 0, host;
  const make = (tag, text) => { const el = document.createElement(tag); if (text) el.textContent = text; return el; };
  async function getBytes(path, limit) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      const response = await fetch(path, {credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: controller.signal});
      if (!response.ok || !response.body) throw new Error('unavailable');
      const reader = response.body.getReader(), chunks = []; let size = 0;
      try {
        while (true) {
          const {done, value} = await reader.read(); if (done) break;
          size += value.byteLength; if (size > limit) throw new Error('oversize'); chunks.push(value);
        }
      } finally { await reader.cancel().catch(() => {}); }
      const bytes = new Uint8Array(size); let offset = 0;
      for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
      return bytes;
    } finally { clearTimeout(timer); }
  }
  const json = bytes => JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes));
  async function notes(manifest) {
    const r = manifest.player_notes;
    if (!r || !Number.isInteger(r.bytes) || r.bytes < 1 || r.bytes > 4096 || !/^[0-9a-f]{64}$/.test(r.sha256)) return [];
    const bytes = await getBytes('/release-notes.json', r.bytes);
    const hash = [...new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))].map(x => x.toString(16).padStart(2, '0')).join('');
    if (hash !== r.sha256 || bytes.length !== r.bytes) return [];
    const data = json(bytes);
    if (data.schema !== 1 || data.source_sha !== manifest.source_commit || !Array.isArray(data.entries) || data.entries.length > 12) return [];
    const seen = new Set();
    for (const row of data.entries) {
      if (!row || typeof row.id !== 'string' || !idPattern.test(row.id) || seen.has(row.id) || !['new','improvement','fix'].includes(row.kind) || typeof row.text !== 'string' || row.text.trim() !== row.text || !row.text.length || [...row.text].length > 160 || /[<>\p{C}]|:\/\//u.test(row.text)) return [];
      seen.add(row.id);
    }
    return data.entries.filter(row => !known.has(row.id));
  }
  function display(entries, candidate) {
    host?.remove();
    host = make('aside'); host.setAttribute('aria-label', 'Nueva versión');
    Object.assign(host.style, {position:'fixed', bottom:'max(12px, env(safe-area-inset-bottom))', right:'12px', zIndex:'2147483000', width:'min(365px, calc(100vw - 24px))'});
    const root = host.attachShadow({mode:'open'});
    const style = make('style', ':host{font:14px/1.35 system-ui;color:#eaf1f7}section{background:#121c27;border:1px solid #607c95;border-radius:12px;padding:12px;box-shadow:0 6px 24px #0008;max-height:min(350px,48vh);overflow:hidden;display:flex;flex-direction:column}.notes{overflow:auto;min-height:0}.actions{display:flex;flex-wrap:wrap;flex-shrink:0}h2{font-size:15px;margin:0 0 7px}ul{padding-left:19px;margin:7px 0}li{margin:4px 0}button,summary{font:inherit;cursor:pointer}button{border:1px solid #607c95;border-radius:7px;padding:8px 12px;color:#eaf1f7;background:#243648;margin:3px}button.primary{background:#d6e8f4;color:#13212d;font-weight:700}summary{margin:6px 0}button:focus-visible,summary:focus-visible{outline:2px solid #fff;outline-offset:2px}');
    const section = make('section'); section.append(make('h2','Nueva versión disponible'));
    if (entries.length) {
      const content = make('div'); content.className = 'notes';
      const list = make('ul'); for (const entry of entries.slice(0,3)) list.append(make('li',entry.text)); content.append(list);
      if (entries.length > 3) { const extra = make('details'), list = make('ul'); extra.append(make('summary','Más novedades')); for (const entry of entries.slice(3)) list.append(make('li',entry.text)); extra.append(list); content.append(extra); }
      section.append(content);
    }
    const apply = make('button','Actualizar'); apply.className = 'primary';
    apply.onclick = () => { if (window.confirm('Se recargará el juego. La partida actual podría perderse. ¿Actualizar ahora?')) location.reload(); };
    const later = make('button','Ahora no'); later.onclick = () => { snoozeUntil = Date.now()+30*60*1000; host.remove(); host = undefined; };
    const actions = make('div'); actions.className = 'actions'; actions.append(apply,later); section.append(actions); root.append(style,section); document.body.append(host); announced = candidate;
  }
  async function check() {
    if (busy || document.hidden || Date.now() < snoozeUntil) return;
    busy = true;
    try {
      const m = json(await getBytes('/release.json', 8192));
      if (m.game !== 'matthias-bridge-squad' || m.environment !== 'staging' || m.host !== location.host || m.authentication?.audience !== 'bridgesquad' || m.authentication?.provider !== 'shadowops-id' || m.authentication?.required !== true || !shaPattern.test(m.source_commit || '') || m.source_commit === current) return;
      if (host && announced === m.source_commit) return;
      let entries = []; try { entries = await notes(m); } catch { /* Optional metadata never blocks updating. */ }
      display(entries, m.source_commit);
    } catch { /* Temporary auth/network issue: do not interrupt play or reauthenticate. */ }
    finally { busy = false; }
  }
  setTimeout(check, 10000); setInterval(check, 60000); document.addEventListener('visibilitychange', check);
})();
