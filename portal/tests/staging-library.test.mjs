import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {stagingGamesForHost} from '../src/stagingLibrary.mjs';

test('staging has ten unique games and ten distinct exact launch destinations',()=>{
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
    'https://staging.tactics.shadowops.dpdns.org/?shadowops=central',
    'https://staging.blackprotocol.shadowops.dpdns.org/',
  ]);
  assert.deepEqual(games.filter(game=>!game.destination),[]);
  assert.equal(new Set(games.map(game=>game.destination)).size,10);
  assert.equal(games.find(game=>game.id==='bridge').genre,'ACCIÓN · ARCADE');
  assert.match(games.find(game=>game.id==='bridge').description,/escuadrón/);
  assert.ok(Object.isFrozen(games));
  assert.ok(games.every(Object.isFrozen));
});
test('never exposes staging links to any other hostname',()=>{
  for (const host of ['shadowops.dpdns.org','localhost','staging.shadowops.dpdns.org.example.net','staging.tactical.shadowops.dpdns.org','shadowops-universe-staging.pages.dev','']) {
    assert.deepEqual(stagingGamesForHost(host),[]);
  }
});

test('only Chronicles and Tactics explicitly select central Identity',()=>{
  const games=stagingGamesForHost('staging.shadowops.dpdns.org');
  for(const game of games.filter(game=>game.destination)) {
    const destination=new URL(game.destination);
    assert.equal(destination.search,['chronicles','tactics'].includes(game.id)?'?shadowops=central':'');
    assert.equal(destination.hash,'');
  }
});
test('ten local key art files are valid WebP and fit their byte budgets',()=>{
  let total=0;
  for (const id of stagingGamesForHost('staging.shadowops.dpdns.org').map(game=>game.id)) {
    const body=readFileSync(new URL('../src/covers/'+id+'-cover.webp',import.meta.url));
    assert.equal(body.subarray(0,4).toString(),'RIFF');
    assert.equal(body.subarray(8,12).toString(),'WEBP');
    assert.ok(body.length>1024 && body.length<250000,id);
    total+=body.length;
  }
  assert.ok(total<1500000);
});

test('illustrated cards stay in one filtered grid, preserve direct links, and avoid blank results', async()=>{
  const {mountStagingLibrary}=await import('../src/stagingLibrary.mjs');
  class Element {
    constructor(tag, className='', text='') {
      this.tag=tag;this.className=className;this.textContent=text;this.children=[];
      this.dataset={};this.style={setProperty:()=>{}};this.attrs={};this.events={};this.hidden=false;this.value='';
      this.classList={add:(name)=>{this.className+=' '+name;}};
    }
    append(...nodes){this.children.push(...nodes);}
    setAttribute(name,value){this.attrs[name]=value;}
    addEventListener(name,fn){this.events[name]=fn;}
  }
  const shell=new Element('div');
  mountStagingLibrary(shell,(...args)=>new Element(...args),'staging.shadowops.dpdns.org');
  const findAll=(node,fn)=>[...(fn(node)?[node]:[]),...node.children.flatMap(n=>findAll(n,fn))];
  const byClass=(name)=>findAll(shell,n=>n.className.split(' ').includes(name));
  const cards=byClass('library-card');
  assert.equal(cards.length,10);
  assert.equal(byClass('library-grid').length,1);
  assert.equal(byClass('library-cover').length,10);
  assert.equal(byClass('library-play').length,10);
  for(const image of byClass('library-cover')){
    assert.equal(image.alt,'');assert.equal(image.width,960);
    assert.ok(image.src.startsWith('file:'));
  }
  assert.equal(byClass('library-cover').filter(img=>img.loading==='eager').length,1);
  const [search,genre]=byClass('library-input');
  search.value='futbol';search.events.input();
  assert.deepEqual(cards.filter(c=>!c.hidden).map(c=>c.dataset.game),['football']);
  search.value='no existe';search.events.input();
  assert.ok(cards.every(c=>c.hidden));assert.equal(byClass('library-empty')[0].hidden,false);
  search.value='';search.events.input();genre.value='DEPORTE';genre.events.change();
  assert.deepEqual(cards.filter(c=>!c.hidden).map(c=>c.dataset.game),['football','billiards']);
  genre.value='';genre.events.change();
  assert.equal(cards.filter(c=>!c.hidden).length,10);
});
