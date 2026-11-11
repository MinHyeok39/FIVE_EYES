// P7-1 directive 10-2: country names. Largest countries first, largest piece's centre, fading at the globe's edge,
// and LAB > simulated region numbers > country names when they collide.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {test} from 'node:test';
import {feature} from 'topojson-client';
import {LABEL_ALPHA, labelCandidates, labelCount, limbAlpha, placeLabels} from '../src/lib/mapLabels.js';

const require = createRequire(import.meta.url);
const countries = require('world-atlas/countries-110m.json');
const fixes = require('../src/data/mapLabels.json');
const candidates = labelCandidates(feature(countries, countries.objects.countries).features, fixes.positions);

test('every country is a candidate, in capitals, largest first', () => {
  assert.equal(candidates.length, 177);
  assert.deepEqual(candidates.slice(0, 5).map(c => c.text), ['RUSSIA', 'ANTARCTICA', 'CANADA', 'UNITED STATES OF AMERICA', 'CHINA']);
  assert.ok(candidates.every(c => c.text === c.text.toUpperCase()));
  assert.ok(candidates.every((c, i) => i === 0 || candidates[i - 1].area >= c.area));
});

test('a country in pieces is named at its largest piece: France on the mainland', () => {
  const france = candidates.find(c => c.key === 'France');
  assert.ok(Math.abs(france.lon - 2.3) < 0.5 && Math.abs(france.lat - 46.6) < 0.5, `${france.lon},${france.lat}`);
});

test('a position fix overrides the centroid', () => {
  const fixed = labelCandidates(feature(countries, countries.objects.countries).features, {France: [5, 45]});
  assert.deepEqual([fixed.find(c => c.key === 'France').lon, fixed.find(c => c.key === 'France').lat], [5, 45]);
});

test('35 names at the default zoom, 70 when enlarged, then all', () => {
  assert.equal(labelCount(1, 177), 35);
  assert.equal(labelCount(0.55, 177), 35);
  assert.equal(labelCount(1.15, 177), 70);
  assert.equal(labelCount(1.45, 177), 177);
  assert.equal(labelCount(1.75, 177), 177);
});

test('names fade to nothing at the globe edge and behind it', () => {
  assert.equal(limbAlpha(1), LABEL_ALPHA);
  // 0.6 is where the fade ends (cos 0.15 + 0.45). In floating point 0.6 - 0.15 is 0.44999999999999996, so the value
  // there is 1e-16 under LABEL_ALPHA: compared within a tolerance, not moved to another input.
  assert.ok(Math.abs(limbAlpha(0.6) - LABEL_ALPHA) < 1e-12, String(limbAlpha(0.6)));
  assert.ok(limbAlpha(0.35) > 0 && limbAlpha(0.35) < LABEL_ALPHA);
  assert.equal(limbAlpha(0.15), 0);
  assert.equal(limbAlpha(-0.5), 0);
});

const box = (key, x, y, w = 40, h = 12) => ({key, x, y, w, h});

test('the first in priority order stays: LAB, then region number, then the larger country', () => {
  const shown = placeLabels([box('lab', 100, 100), box('sim:asia', 110, 102), box('CHINA', 300, 100), box('MONGOLIA', 310, 104)]);
  assert.deepEqual(shown.map(b => b.key), ['lab', 'CHINA']);
});

test('boxes 4px apart or more both stay', () => {
  assert.equal(placeLabels([box('a', 0, 0, 10, 10), box('b', 14.1, 0, 10, 10)]).length, 2);
  assert.equal(placeLabels([box('a', 0, 0, 10, 10), box('b', 13.9, 0, 10, 10)]).length, 1);
});

test('a shown name stays one more frame on a new clash, then leaves (no blinking while turning)', () => {
  const state = new Map();
  assert.deepEqual(placeLabels([box('lab', 0, 0), box('PERU', 200, 0)], state).map(b => b.key), ['lab', 'PERU']);
  assert.deepEqual(placeLabels([box('lab', 0, 0), box('PERU', 10, 0)], state).map(b => b.key), ['lab', 'PERU']);
  assert.deepEqual(placeLabels([box('lab', 0, 0), box('PERU', 10, 0)], state).map(b => b.key), ['lab']);
  assert.deepEqual(placeLabels([box('lab', 0, 0), box('PERU', 10, 0)], state).map(b => b.key), ['lab']);
});

test('a name gone behind the globe is forgotten', () => {
  const state = new Map();
  placeLabels([box('PERU', 0, 0)], state);
  placeLabels([], state);
  assert.equal(state.has('PERU'), false);
});
