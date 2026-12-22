// The staging library is separate from the legacy three-world observatory.
// No guessed production, preview or standalone destinations.
import {PORTAL_HOSTS} from './catalog.mjs';

const GAMES = Object.freeze([
  [
    "chess",
    "Chess Studio",
    "ESTRATEGIA · AJEDREZ",
    "Una guerra de ingenio. Un rival que recuerda.",
    "#d8ae72",
    "chess-studio"
  ],
  [
    "chronicles",
    "Chronicles of Matthias",
    "FANTASÍA · AVENTURA",
    "Explora mazmorras, descubre secretos y escribe tu historia.",
    "#d78556",
    "chronicles"
  ],
  [
    "star",
    "Star Adventures",
    "CIENCIA FICCIÓN · EXPLORACIÓN",
    "Recorre una galaxia desconocida. Cada salto es una decisión.",
    "#75bed2",
    "staradvs"
  ],
  [
    "tactical",
    "Tactical ShadowOps",
    "ESTRATEGIA · TURNOS",
    "Dirige tu compañía de mercenarios entre contratos y operaciones.",
    "#9ba981",
    "tactical"
  ],
  [
    "football",
    "Football of Matthias",
    "DEPORTE · FÚTBOL",
    "Domina el campo con tu equipo, jugada a jugada.",
    "#94c89e",
    "football"
  ],
  [
    "pawn",
    "Pawn Action",
    "ACCIÓN · ARCADE",
    "Una aventura de acción en pixel art.",
    "#d98f69",
    "pawnaction"
  ],
  [
    "billiards",
    "Billiards of Matthias",
    "DEPORTE · BILLAR",
    "Precisión, ángulos y control de cada golpe.",
    "#71baaa",
    "snooker"
  ],
  [
    "bridge",
    "Matthias Bridge Squad",
    "ESTRATEGIA · CARTAS",
    "Cada baza cuenta. Juega con tu equipo.",
    "#bbaaec",
    "bridgesquad"
  ],
  [
    "tactics",
    "Tactics of Matthias",
    "ESTRATEGIA · FANTASÍA",
    "Modo integrado en Chronicles of Matthias.",
    "#bfa58d",
    null,
    "Dentro de Chronicles"
  ],
  [
    "black-protocol",
    "ShadowOps: Black Protocol",
    "ACCIÓN · 3D",
    "Un nuevo mundo está tomando forma.",
    "#a0a9ba",
    null,
    "En desarrollo"
  ]
].map(([id,title,genre,description,tone,subdomain,availability]) =>
  Object.freeze({id,title,genre,description,tone,
    destination: subdomain ? `https://staging.${subdomain}.shadowops.dpdns.org/` : null,
    availability: subdomain ? 'Jugar' : availability,
  })
));

export function stagingGamesForHost(hostname) {
  return hostname === PORTAL_HOSTS.staging ? GAMES : Object.freeze([]);
}

export function mountStagingLibrary(shell, el, hostname) {
  const games = stagingGamesForHost(hostname);
  if (!games.length) throw new Error('Staging library requires the canonical staging host');
  const main = el('main', 'library-main');
  const heading = el('div', 'library-heading');
  heading.append(
    el('p','eyebrow','EL UNIVERSO SHADOWOPS / COLECCIÓN'),
    el('h1','library-title','Elige tu próxima obsesión.'),
    el('p','library-intro','Mundos independientes. Una puerta de entrada.'),
  );
  main.append(heading);
  const collection = el('section','library-collection');
  const label = el('h2','library-section-title','Todos los juegos');
  label.id = 'library-games-heading';
  collection.setAttribute('aria-labelledby',label.id);
  const grid = el('div','library-grid');
  games.forEach((game,index) => {
    const card = el('article','library-card');
    card.dataset.game = game.id;
    card.style.setProperty('--game-tone',game.tone);
    const meta = el('div','library-meta');
    meta.append(el('span','library-number',String(index+1).padStart(2,'0')),
      el('span','library-genre',game.genre));
    card.append(meta,el('h3','library-game-title',game.title),
      el('p','library-description',game.description));
    if (game.destination) {
      const link = el('a','library-play','Jugar ↗');
      link.href = game.destination;
      link.rel = 'noopener noreferrer';
      link.setAttribute('aria-label',`Jugar a ${game.title} en staging`);
      card.append(link);
    } else {
      card.append(el('span','library-status',game.availability));
    }
    grid.append(card);
  });
  collection.append(label,grid);
  main.append(collection);
  shell.append(main);
  const footer = el('footer','footer');
  footer.append(el('span','','SHADOWOPS · A COLLECTION OF BEAUTIFUL OBSESSIONS'),
    el('span','','STAGING · CATÁLOGO DE PRUEBAS'));
  shell.append(footer);
}
