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
    "ACCIÓN · ARCADE",
    "Dirige tu escuadrón, cruza puertas de bonificación y supera cada misión.",
    "#bbaaec",
    "bridgesquad"
  ],
  [
    "tactics",
    "Tactics of Matthias",
    "ESTRATEGIA · FANTASÍA",
    "Combate por casillas y progresión táctica en el universo de Matthias.",
    "#bfa58d",
    null,
    "Juego independiente en desarrollo"
  ],
  [
    "black-protocol",
    "ShadowOps: Black Protocol",
    "ACCIÓN · 3D",
    "Intriga, decisiones y espionaje en un mundo de sombras.",
    "#a0a9ba",
    null,
    "En desarrollo"
  ]
].map(([id,title,genre,description,tone,subdomain,availability]) =>
  Object.freeze({id,title,genre,description,tone,
    // Chronicles still supports the legacy Chess issuer. Select its existing
    // central-staging bootstrap explicitly when coming from this protected
    // catalogue; this marker is not a token or proof of authentication.
    destination: subdomain ? `https://staging.${subdomain}.shadowops.dpdns.org/${id === 'chronicles' ? '?shadowops=central' : ''}` : null,
    availability: subdomain ? 'Jugar' : availability,
  })
));

// R2-sourced, SHA-256 verified and bundled at build; no browser cross-origin fetch.
const COVERS = Object.freeze({
  chess: new URL('./covers/chess-cover.webp', import.meta.url).href,
  chronicles: new URL('./covers/chronicles-cover.webp', import.meta.url).href,
  star: new URL('./covers/star-cover.webp', import.meta.url).href,
  tactical: new URL('./covers/tactical-cover.webp', import.meta.url).href,
  football: new URL('./covers/football-cover.webp', import.meta.url).href,
  pawn: new URL('./covers/pawn-cover.webp', import.meta.url).href,
  billiards: new URL('./covers/billiards-cover.webp', import.meta.url).href,
  bridge: new URL('./covers/bridge-cover.webp', import.meta.url).href,
  tactics: new URL('./covers/tactics-cover.webp', import.meta.url).href,
  'black-protocol': new URL('./covers/black-protocol-cover.webp', import.meta.url).href,
});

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
  const toolbar = el('div','library-toolbar');
  const searchLabel = el('label','library-control','Buscar un juego');
  const search = el('input','library-input');
  search.type = 'search';
  search.placeholder = 'Nombre o género';
  searchLabel.append(search);
  const genreLabel = el('label','library-control','Explorar por género');
  const genre = el('select','library-input');
  const genres = [...new Set(games.flatMap(game => game.genre.split(' · ')))].sort((a,b) => a.localeCompare(b,'es'));
  for (const value of ['',...genres]) {
    const option = el('option','',value || 'Todos los géneros');
    option.value = value;
    genre.append(option);
  }
  genreLabel.append(genre);
  toolbar.append(searchLabel,genreLabel);
  const count = el('p','library-count');
  count.setAttribute('role','status');
  const grid = el('div','library-grid');
  const cards = [];
  games.forEach((game,index) => {
    const card = el('article','library-card');
    card.dataset.game = game.id;
    card.style.setProperty('--game-tone',game.tone);
    if (COVERS[game.id]) {
      card.classList.add('library-card--illustrated');
      const frame = el('div','library-cover-frame');
      const cover = el('img','library-cover');
      cover.src = COVERS[game.id];
      cover.alt = ''; // Decorative key art; the card title is the accessible name.
      cover.width = 960;
      cover.height = game.id === 'tactical' ? 540 : 640;
      cover.loading = index === 0 ? 'eager' : 'lazy';
      cover.decoding = 'async';
      frame.append(cover);
      card.append(frame);
    }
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
    cards.push({game,card});
  });
  const empty = el('p','library-empty','No hay juegos con esos filtros. Prueba otra búsqueda o género.');
  const normalize = value => value.normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLocaleLowerCase('es');
  function filterGames() {
    const query = normalize(search.value.trim());
    let visible = 0;
    for (const {game,card} of cards) {
      const matches = normalize(`${game.title} ${game.genre} ${game.description}`).includes(query)
        && (!genre.value || game.genre.split(' · ').includes(genre.value));
      card.hidden = !matches;
      if (matches) visible++;
    }
    count.textContent = `${visible} ${visible === 1 ? 'juego' : 'juegos'} de ${games.length}`;
    empty.hidden = visible !== 0;
  }
  search.addEventListener('input',filterGames);
  genre.addEventListener('change',filterGames);
  filterGames();
  collection.append(label,toolbar,count,grid,empty);
  main.append(collection);
  shell.append(main);
  const footer = el('footer','footer');
  footer.append(el('span','','SHADOWOPS · A COLLECTION OF BEAUTIFUL OBSESSIONS'),
    el('span','','STAGING · CATÁLOGO DE PRUEBAS'));
  shell.append(footer);
}
