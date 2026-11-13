// P7-1 A: the simulated feed. Its numbers are never real, and it never makes an IP address.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {test} from 'node:test';
import {SimulatedFeed, TYPE_KEYS, checkSimConfig, createRng} from '../src/lib/attackSim.js';

const config = createRequire(import.meta.url)('../src/data/attackSim.json');
const noBurst = {...config, burst: {...config.burst, probability_per_second: 0}};

test('the config file passes its own check and keeps the four colours of the directive', () => {
  assert.doesNotThrow(() => checkSimConfig(config));
  assert.deepEqual(Object.fromEntries(TYPE_KEYS.map(k => [k, config.types[k].color])), {recon: '#F8FAFC', web: '#FACC15', auth: '#4ADE80', exploit: '#F43F5E'});
});

test('a bad config is refused with what is wrong', () => {
  assert.throws(() => checkSimConfig({...config, rate_per_second: [6, 2]}), /rate_per_second/);
  assert.throws(() => checkSimConfig({...config, sources: [{...config.sources[0], src_ip: 'x'}]}), /주소 필드/);
  assert.throws(() => checkSimConfig({...config, sources: [{...config.sources[0], region: 'mars'}]}), /region/);
  assert.throws(() => checkSimConfig({...config, hold_seconds: 0}), /hold_seconds/);
});

test('the same seed gives the same stream', () => {
  const a = new SimulatedFeed(config, createRng(7)), b = new SimulatedFeed(config, createRng(7));
  for (let i = 0; i < 50; i++) assert.deepEqual(a.pull(0.1), b.pull(0.1));
});

test('without bursts, each simulated second makes between the configured bounds', () => {
  const [lo, hi] = config.rate_per_second;
  const feed = new SimulatedFeed(noBurst, createRng(3));
  let total = 0;
  for (let second = 0; second < 300; second++) {
    let n = 0;
    for (let i = 0; i < 10; i++) n += feed.pull(0.1).length;
    total += n;
    assert.ok(n >= Math.floor(lo) - 1 && n <= Math.ceil(hi) + 1, `second ${second}: ${n}`); // the carry moves at most one across a second
  }
  assert.ok(total >= lo * 300 - 1 && total <= hi * 300, String(total));
});

test('the rate is about 15% under the first draft (10-4: [2, 6] and 0.03 before)', () => {
  assert.deepEqual(config.rate_per_second, [1.7, 5]);
  assert.equal(config.burst.probability_per_second, 0.025);
});

test('types follow the configured ratio within 3 points, and every attack goes to FIVE_EYES', () => {
  // P6-8 B: the only destination is FIVE_EYES, so the share to the lab is 100% (was ~80% with the other city targets).
  const feed = new SimulatedFeed(config, createRng(11)), n = 20000;
  const types = Object.fromEntries(TYPE_KEYS.map(k => [k, 0]));
  let lab = 0;
  for (let i = 0; i < n; i++) {
    const a = feed.make();
    types[a.type]++;
    if (a.to.lab) lab++;
  }
  for (const k of TYPE_KEYS) assert.ok(Math.abs(types[k] / n - config.type_ratio[k]) < 0.03, k);
  assert.equal(lab, n);  // every attack ends at the lab destination
});

test('P6-8 B: a fixed-seed run of 1,000 attacks all arrive at FIVE_EYES, from varied sources', () => {
  const feed = new SimulatedFeed(config, createRng(42)), attacks = [];
  while (attacks.length < 1000) attacks.push(...feed.pull(0.25));
  assert.ok(attacks.length >= 1000);
  assert.ok(attacks.every(a => a.to.name === 'FIVE_EYES'));
  assert.ok(new Set(attacks.map(a => a.from.name)).size > 1);  // 출발 도시는 그대로 여러 곳
  assert.ok(attacks.every(a => a.from.lon !== a.to.lon || a.from.lat !== a.to.lat));  // no zero-length line
});

test('bursts send a run of attacks from one city', () => {
  const feed = new SimulatedFeed({...config, rate_per_second: [0, 0], burst: {...config.burst, probability_per_second: 1}}, createRng(5));
  const out = [];
  for (let i = 0; i < 25; i++) out.push(...feed.pull(0.1));
  assert.ok(out.length >= 10, String(out.length));
  const first = out[0].from.name;
  assert.ok(out.filter(a => a.from.name === first).length >= 10);
});

test('nothing made looks like an IP address and no field is named like one', () => {
  const feed = new SimulatedFeed(config, createRng(9));
  const all = [];
  for (let i = 0; i < 200; i++) all.push(...feed.pull(0.25));
  const text = JSON.stringify(all);
  assert.ok(!/\b\d{1,3}(\.\d{1,3}){3}\b/.test(text));
  assert.ok(!/:[0-9a-f]{1,4}:/i.test(text.replace(/"[a-z_]+":/g, '')));
  assert.ok(!/"[^"]*(ip|addr)[^"]*":/i.test(text));
  assert.ok(all.every(a => a.from.lon !== a.to.lon || a.from.lat !== a.to.lat));
});

test('a stopped clock makes nothing', () => {
  const feed = new SimulatedFeed(config, createRng(1));
  assert.deepEqual(feed.pull(0), []);
  assert.deepEqual(feed.pull(-1), []);
});

// 11-06 rule, checked over the whole frontend on 11-12 (commit C): no "LAB" in any string of the code or data, drawn or
// not. The LAB destination keeps its lab flag; its name is FIVE_EYES, as the map marker says.
import {readFileSync, readdirSync, statSync} from 'node:fs';

test('the simulated LAB destination is named FIVE_EYES and flagged lab', () => {
  const lab = config.destinations.filter(d => d.lab);
  assert.deepEqual(lab.map(d => d.name), ['FIVE_EYES']);
});

test('no string in frontend/src says "LAB" (comments are not screen text)', () => {
  const root = new URL('../src/', import.meta.url);
  const files = [];
  const walk = dir => readdirSync(dir).forEach(name => {
    const url = new URL(name, dir);
    if (statSync(url).isDirectory()) walk(new URL(name + '/', dir));
    else if (/\.(js|jsx|json|css)$/.test(name)) files.push(url);
  });
  walk(root);
  const found = [];
  for (const url of files) {
    const text = readFileSync(url, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1');
    const strings = [...text.matchAll(/(['"`])((?:\\.|(?!\1).)*)\1/g)].map(m => m[2]);
    for (const s of strings) if (/\bLAB\b/.test(s)) found.push(`${url.pathname.split('/src/')[1]}: ${s.slice(0, 60)}`);
  }
  assert.ok(files.length > 50, String(files.length));
  assert.deepEqual(found, []);
});
