// P7-1 10-9: the flat view centred on Korea; lines whose short way crosses the seam are drawn across it (decision B);
// names and region boxes stay inside the map outline.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {test} from 'node:test';
import {geoContains, geoNaturalEarth1} from 'd3-geo';
import {feature} from 'topojson-client';
import {FLAT_CENTRE_LON, fitFlat, flatRoute, insideOutline, wrapLon} from '../src/lib/flatMath.js';
import {ROUTE_SEGMENTS, bezierAt, bezierControl} from '../src/lib/globeMath.js';

const require = createRequire(import.meta.url);
const sim = require('../src/data/attackSim.json');
const fixes = require('../src/data/mapLabels.json');
const countries = require('world-atlas/countries-110m.json');
const SIZES = [[1280, 680], [1280, 800], [1440, 900], [1920, 936], [1920, 1075]];
const flat = (w, h, zoom = 1) => fitFlat(geoNaturalEarth1().rotate([-FLAT_CENTRE_LON, 0]), w, h, zoom);
const EDGE = 179.9999;
const edges = (p, lat) => [p([FLAT_CENTRE_LON - EDGE, lat])[0], p([FLAT_CENTRE_LON + EDGE, lat])[0]];

test('Korea (127E, 37N) is in the horizontal middle of the flat view, at every size and zoom', () => {
  for (const [w, h] of SIZES) {
    for (const zoom of [0.8, 1, 1.15, 2.5]) assert.ok(Math.abs(flat(w, h, zoom)([127, 37])[0] - w / 2) < 1e-6, `${w}x${h} x${zoom}`);
  }
});

test('the seam runs down the Atlantic at 53W, and the whole map keeps the old margins', () => {
  const p = flat(1280, 800);
  assert.ok(p([-53.1, 0])[0] > 1200 && p([-52.9, 0])[0] < 80);
  const [left, right] = edges(p, 0);
  assert.ok(Math.abs(left - 1280 * 0.04) < 0.5 && Math.abs(right - 1280 * 0.96) < 0.5, `${left} ${right}`);
  assert.equal(wrapLon(-53 - 127), -180, 'the seam is centre - 180');
});

// P6-8 B: the only simulated destination is now FIVE_EYES (127E), the map centre, so no attack line crosses the seam.
// The seam-wrapping geometry still needs exercising, so pair the source cities with one another (distinct), which
// includes trans-Pacific lines that do cross. These endpoints test map math only; they are not attack targets.
const pairs = sim.sources.flatMap((s, i) => sim.sources.slice(i + 1).map(d => [s, d]));
const longest = route => Math.max(...route.points.slice(1).map((q, k) => (k + 1 === route.gap ? 0 : Math.abs(q[0] - route.points[k][0]))));

test('a line that stays on the map is the same raised Bezier as before', () => {
  const p = flat(1280, 800), from = [116.4, 39.9], to = [126.978, 37.5665];
  const r = flatRoute(p, from, to), a = p(from), b = p(to), c = bezierControl(a, b);
  assert.equal(r.gap, -1);
  assert.equal(r.points.length, ROUTE_SEGMENTS + 1);
  r.points.forEach(([x, y, t], k) => {
    assert.equal(t, k / ROUTE_SEGMENTS);
    assert.deepEqual([x, y], bezierAt(a, c, b, t));
  });
});

test('a line whose short way crosses the seam goes that way: out at one edge, in at the other, no stripe across the map', () => {
  for (const [w, h] of SIZES) {
    const p = flat(w, h), mapWidth = edges(p, 0)[1] - edges(p, 0)[0];
    let crossing = 0;
    for (const [s, d] of pairs) {
      const r = flatRoute(p, [s.lon, s.lat], [d.lon, d.lat]);
      assert.deepEqual(r.points[0].slice(0, 2), r.a);
      assert.deepEqual(r.points.at(-1).slice(0, 2), r.b);
      assert.ok(r.points.every((q, k) => k === 0 || q[2] >= r.points[k - 1][2]), 'along the line in order');
      const shortWay = Math.abs(wrapLon(d.lon - FLAT_CENTRE_LON) - wrapLon(s.lon - FLAT_CENTRE_LON)) > 180;
      assert.equal(r.gap > 0, shortWay, `${s.name} -> ${d.name}`);
      assert.ok(longest(r) < 0.2 * mapWidth, `${w}x${h} ${s.name} -> ${d.name}: ${longest(r)}`);
      if (r.gap > 0) {
        crossing++;
        const out = r.points[r.gap - 1], back = r.points[r.gap];
        assert.equal(out[2], back[2]);
        // Both ends of the jump lie on the map outline, on opposite sides, at the same height.
        const [lonOut, latOut] = p.invert(out), [lonBack] = p.invert(back);
        assert.ok(Math.abs(wrapLon(lonOut - FLAT_CENTRE_LON)) > 179.99 && Math.abs(wrapLon(lonBack - FLAT_CENTRE_LON)) > 179.99, `${s.name} -> ${d.name}`);
        assert.ok(Math.abs(out[1] - back[1]) < 1e-6 && Math.abs(out[0] + back[0] - 2 * p([FLAT_CENTRE_LON, latOut])[0]) < 1e-6);
        assert.ok(r.points.every(q => q[1] > 0), 'stays below the top of the window');
      }
    }
    assert.ok(crossing > 0);
  }
});

test('Frankfurt to New York leaves the left edge and comes in at the right edge (westward, the short way)', () => {
  const p = flat(1280, 800), r = flatRoute(p, [8.68, 50.11], [-74.01, 40.71]);
  assert.ok(r.gap > 0);
  assert.ok(r.points[r.gap - 1][0] < 640 && r.points[r.gap][0] > 640);
  assert.ok(r.points.slice(0, r.gap).every((q, k) => k === 0 || q[0] <= r.points[k - 1][0]), 'westward to the left edge');
  assert.ok(r.points.slice(r.gap).every((q, k) => k === 0 || q[0] <= r.points[r.gap + k - 1][0]), 'and on westward from the right edge');
});

test('a box near the seam is moved inside the map outline; one in the middle is left where it is', () => {
  for (const [w, h] of SIZES) {
    const p = flat(w, h);
    for (const [key, region] of Object.entries(sim.regions)) {
      const [x, y] = p([region.lon, region.lat]), box = {x, y, w: 113, h: 36};
      const nx = insideOutline(p, box);
      for (const yy of [y - 18, y + 18]) {
        const [left, right] = edges(p, p.invert([w / 2, yy])[1]);
        assert.ok(nx - 56.5 >= left + 3.99 && nx + 56.5 <= right - 3.99, `${w}x${h} ${key}`);
      }
      if (key === 'asia') assert.equal(nx, x);
    }
  }
});

test("Brazil's name is on the larger, eastern part the seam leaves (52%), inside Brazil", () => {
  const brazil = feature(countries, countries.objects.countries).features.find(f => f.properties.name === 'Brazil');
  const at = fixes.positions.Brazil;
  assert.ok(geoContains(brazil, at));
  assert.ok(at[0] > FLAT_CENTRE_LON - 180, 'east of the seam at 53W');
  assert.ok(flat(1280, 800)(at)[0] < 200, 'on the left side of the map');
});
