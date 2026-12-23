import test from 'node:test';
import assert from 'node:assert/strict';
import {stagingGamesForHost} from '../src/stagingLibrary.mjs';

test('staging has ten unique games and eight distinct exact launch destinations',()=>{
  const games=stagingGamesForHost('staging.shadowops.dpdns.org');
  assert.equal(games.length,10);
  assert.equal(new Set(games.map(game=>game.id)).size,10);
  assert.deepEqual(games.filter(game=>game.destination).map(game=>game.destination),[
    'https://staging.chess-studio.shadowops.dpdns.org/',
    'https://staging.chronicles.shadowops.dpdns.org/?shadowops=central',
    'https://staging.staradvs.shadowops.dpdns.org/',
    'https://staging.tactical.shadowops.dpdns.org/',
    'https://staging.football.shadowops.dpdns.org/',
    'https://staging.pawnaction.shadowops.dpdns.org/',
    'https://staging.snooker.shadowops.dpdns.org/',
    'https://staging.bridgesquad.shadowops.dpdns.org/',
  ]);
  assert.deepEqual(games.filter(game=>!game.destination).map(game=>[game.id,game.availability]),[
    ['tactics','Dentro de Chronicles'],['black-protocol','En desarrollo'],
  ]);
  assert.ok(Object.isFrozen(games));
  assert.ok(games.every(Object.isFrozen));
});
test('never exposes staging links to any other hostname',()=>{
  for (const host of ['shadowops.dpdns.org','localhost','staging.shadowops.dpdns.org.example.net','staging.tactical.shadowops.dpdns.org','shadowops-universe-staging.pages.dev','']) {
    assert.deepEqual(stagingGamesForHost(host),[]);
  }
});

test('only Chronicles selects the transitional central Identity provider',()=>{
  const games=stagingGamesForHost('staging.shadowops.dpdns.org');
  for(const game of games.filter(game=>game.destination)) {
    const destination=new URL(game.destination);
    assert.equal(destination.search,game.id==='chronicles'?'?shadowops=central':'');
    assert.equal(destination.hash,'');
  }
});
