import assert from 'node:assert/strict';
import {test} from 'node:test';
import {geoDistance, geoInterpolate, geoRotation} from 'd3-geo';
import {MAX_ARCS, arcPoints, arcsFromWorld, frameTier, isFront, seededStars, visibleArcs} from '../src/lib/globeMath.js';

test('the sky is the same on every load', () => {
  assert.deepEqual(seededStars(), seededStars());
  assert.equal(seededStars().length, 250);
  const stars = seededStars();
  assert.ok(stars.every(s => s.x > 0 && s.x < 1 && s.y > 0 && s.y < 1));
  const bright = stars.filter(s => s.bright).length;
  assert.ok(bright > 0 && bright < 60);
});

test('rotation is capped at 30 fps and slows as drawing gets longer', () => {
  assert.ok(Math.abs(frameTier(1).interval - 1000 / 30) < 0.01);
  const tiers = [1, 12, 25, 60].map(frameTier);
  for (let i = 1; i < tiers.length; i++) {
    assert.ok(tiers[i].interval > tiers[i - 1].interval);
    assert.ok(tiers[i].speed <= tiers[i - 1].speed);
    assert.equal(tiers[i].stop, false);
  }
  assert.ok(tiers.every(t => t.interval >= 1000 / 30));
  assert.equal(frameTier(81).stop, true);
});

test('an arc starts and ends on the sphere and is lifted by the design formula', () => {
  const from = [103.8, 1.3], to = [127, 37.5], rotate = [-108, -28];
  const lifted = arcPoints(from, to, rotate, 100, 0, 0);
  assert.equal(lifted.length, 49);
  const rotation = geoRotation(rotate), route = geoInterpolate(from, to);
  const flat = t => {
    const [lambda, phi] = rotation(route(t)).map(v => (v * Math.PI) / 180);
    return {x: 100 * Math.cos(phi) * Math.sin(lambda), y: -100 * Math.sin(phi)};
  };
  const close = (a, b) => assert.ok(Math.abs(a - b) < 1e-6, `${a} != ${b}`);
  close(lifted[0].x, flat(0).x);
  close(lifted[48].y, flat(1).y);
  close(Math.hypot(lifted[24].x, lifted[24].y) / Math.hypot(flat(0.5).x, flat(0.5).y), 1 + 0.32 * geoDistance(from, to));
});

test('at most 200 arcs, newest kept, oldest faintest', () => {
  const arcs = Array.from({length: MAX_ARCS + 50}, (_, i) => ({id: i}));
  const shown = visibleArcs(arcs);
  assert.equal(shown.length, MAX_ARCS);
  assert.equal(shown.at(-1).id, MAX_ARCS + 49);
  assert.equal(shown[0].id, 50);
  assert.ok(shown[0].alpha < shown.at(-1).alpha);
  assert.equal(shown.at(-1).alpha, 1);
});

test('no arc without an online sensor with a position', () => {
  const points = [{lat: 1, lon: 2, geo_ip: '203.0.113.1'}];
  assert.deepEqual(arcsFromWorld(null), []);
  assert.deepEqual(arcsFromWorld({status: 'sensor_offline', sensor: {lat: 1, lon: 2}, points}), []);
  assert.deepEqual(arcsFromWorld({status: 'online', sensor: {lat: null, lon: null}, points}), []);
  const arcs = arcsFromWorld({status: 'online', sensor: {lat: 37.5, lon: 127}, points});
  assert.deepEqual(arcs[0].from, [2, 1]);
  assert.deepEqual(arcs[0].to, [127, 37.5]);
});

test('a marker is hidden on the far side', () => {
  assert.equal(isFront([127, 37.5], [-108, -28]), true);
  assert.equal(isFront([-60, -30], [-108, -28]), false);
});
