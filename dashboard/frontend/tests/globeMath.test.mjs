import assert from 'node:assert/strict';
import {test} from 'node:test';
import {geoDistance, geoInterpolate, geoRotation} from 'd3-geo';
import {MAX_ARCS, MAX_LIFT, arcPoints, arcsFromWorld, frameTier, isFront, liftOf, seededStars, visibleArcs} from '../src/lib/globeMath.js';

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

// 10-6 changed the rule: 0.32 x distance as before, but never above MAX_LIFT (1.2 x the radius). Singapore to Seoul is about
// 0.72 rad, so this arc is now held at the cap (0.23 under the old formula).
test('an arc starts and ends on the sphere and is lifted by the design formula, capped at 1.2 x the radius', () => {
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
  close(Math.hypot(lifted[24].x, lifted[24].y) / Math.hypot(flat(0.5).x, flat(0.5).y), 1 + Math.min(0.32 * geoDistance(from, to), MAX_LIFT));
});

test('a short line rises by the old formula; no line rises above 1.2 x the radius (10-6)', () => {
  assert.equal(MAX_LIFT, 0.2);
  assert.equal(liftOf(0.3, 0), 1);
  assert.equal(liftOf(0.3, 1), 1);
  assert.ok(Math.abs(liftOf(0.3, 0.5) - (1 + 0.32 * 0.3)) < 1e-12, 'short: unchanged');
  const ashburnSeoul = geoDistance([-77.49, 39.04], [126.978, 37.5665]);
  assert.ok(ashburnSeoul > 1.5);
  assert.ok(Math.abs(liftOf(ashburnSeoul, 0.5) - 1.2) < 1e-12, 'long: held at the cap');
  for (let d = 0; d <= Math.PI; d += 0.05) for (let t = 0; t <= 1; t += 0.05) assert.ok(liftOf(d, t) <= 1 + MAX_LIFT + 1e-12);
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

// P7-1 A: the flat map's arc and the shared lift formula.
import {bezierAt, bezierControl, liftedPoint, viewCos} from '../src/lib/globeMath.js';

test('one lifted point is the same as the matching point of arcPoints', () => {
  const from = [10, 50], to = [126.978, 37.5665], rotate = [-108, -28];
  const all = arcPoints(from, to, rotate, 300, 500, 400);
  const route = geoInterpolate(from, to), distance = geoDistance(from, to), rotation = geoRotation(rotate);
  for (const i of [0, 12, 24, 48]) assert.deepEqual(liftedPoint(rotation, route(i / 48), i / 48, distance, 300, 500, 400), all[i]);
});

test('the flat arc rises above the straight line, by 0.3 of its length, and longer arcs rise higher', () => {
  const a = [100, 300], b = [500, 300];
  const c = bezierControl(a, b);
  assert.deepEqual(c, [300, 300 - 0.3 * 400]);
  assert.deepEqual(bezierAt(a, c, b, 0), a);
  assert.deepEqual(bezierAt(a, c, b, 1), b);
  assert.equal(bezierAt(a, c, b, 0.5)[1], 300 - 0.15 * 400);
  const longer = bezierControl([100, 300], [900, 300]);
  assert.ok(longer[1] < c[1]);
  assert.ok(bezierControl([500, 300], [100, 300])[1] < 300, 'up the screen whichever way the arc goes');
  assert.deepEqual(bezierControl(a, a), a);
});

test('viewCos is 1 at the centre of the view and 0 at its edge', () => {
  assert.ok(Math.abs(viewCos([108, 28], [-108, -28]) - 1) < 1e-9);
  assert.ok(Math.abs(viewCos([108 + 90, 0], [-108, 0])) < 1e-9);
  assert.ok(viewCos([-72, -28], [-108, -28]) < -0.99);
});

// P7-1 10-4: lines are projected from unit vectors without trigonometry per point; the globe hides what is behind it.
import {ROUTE_SEGMENTS, projectVector, routeVectors, unitVector, viewRotation} from '../src/lib/globeMath.js';

test('projectVector puts a route point where liftedPoint does', () => {
  const from = [10, 50], to = [126.978, 37.5665];
  const route = geoInterpolate(from, to), distance = geoDistance(from, to), path = routeVectors(route, distance);
  for (const rotate of [[-108, -28], [40, 15], [170, -60]]) {
    const rotation = geoRotation(rotate), rot = viewRotation(rotate);
    for (const k of [0, 5, 16, 31, ROUTE_SEGMENTS]) {
      const t = k / ROUTE_SEGMENTS, o = k * 4;
      const a = liftedPoint(rotation, route(t), t, distance, 300, 500, 400);
      const b = projectVector(rot, path[o], path[o + 1], path[o + 2], path[o + 3], 300, 500, 400);
      assert.ok(Math.abs(a.x - b.x) < 1e-6 && Math.abs(a.y - b.y) < 1e-6, `${rotate} t=${t}`);
    }
  }
});

test('a point behind the globe is hidden inside its disc and seen beside it', () => {
  const rot = viewRotation([0, 0]); // looking at lon 0, lat 0
  const behind = unitVector([180, 0]), front = unitVector([0, 0]), side = unitVector([100, 0]);
  assert.equal(projectVector(rot, ...front, 1, 300, 0, 0).visible, true);
  assert.equal(projectVector(rot, ...behind, 1, 300, 0, 0).visible, false);
  assert.equal(projectVector(rot, ...behind, 1.5, 300, 0, 0).visible, false, 'straight behind stays inside the disc however high');
  assert.equal(projectVector(rot, ...side, 1, 300, 0, 0).visible, false, 'just past the edge on the surface is hidden');
  assert.equal(projectVector(rot, ...side, 1.3, 300, 0, 0).visible, true, 'lifted high enough it shows beside the globe');
});
