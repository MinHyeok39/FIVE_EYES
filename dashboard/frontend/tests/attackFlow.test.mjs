// P7-1 A: the flow both map views share. Each attack is a line that grows, stays whole about a second, then fades (10-4).
// At most 200 lines, the oldest dim first; a stop does not come back as a burst.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {test} from 'node:test';
import {AttackFlow, FADE_FROM, MAX_STEP_MS} from '../src/lib/attackFlow.js';
import {SimulatedFeed, createRng} from '../src/lib/attackSim.js';
import {MAX_ARCS, ROUTE_SEGMENTS} from '../src/lib/globeMath.js';

const config = createRequire(import.meta.url)('../src/data/attackSim.json');

/** A feed that hands out exactly what the test puts in. */
function scripted() {
  const queue = [];
  const real = new SimulatedFeed(config, createRng(2));
  return {queue, pull: () => queue.splice(0), make: () => real.make()};
}
const attack = (type = 'web', region = 'europe') => ({type, from: {name: 'A', lon: 10, lat: 50, region}, to: {name: 'LAB', lon: 126.978, lat: 37.5665, lab: true}});
const run = (flow, ms) => { for (let left = ms; left > 0; left -= 50) flow.advance(Math.min(50, left)); };

test('a line grows over its travel time, stays whole for hold_seconds, fades for fade_seconds, then leaves', () => {
  const feed = scripted(), flow = new AttackFlow(feed, config);
  feed.queue.push(attack());
  flow.advance(10);
  const arc = flow.arcs[0];
  assert.ok(arc.travel >= 1600 && arc.travel <= 2400, String(arc.travel));
  assert.equal(arc.hold, config.hold_seconds * 1000);
  assert.equal(arc.fade, config.fade_seconds * 1000);
  // A line is born at the clock of the step that brought it, so it starts at its source and grows with the clock.
  assert.deepEqual(flow.phase(arc), {stage: 'grow', t: 0, ripple: null});
  flow.advance(100);
  assert.ok(Math.abs(flow.phase(arc).t - 100 / arc.travel) < 1e-12);
  run(flow, arc.travel - 100 + 20);
  const arrived = flow.phase(arc);
  assert.equal(arrived.stage, 'hold');
  assert.ok(arrived.ripple > 0 && arrived.ripple < 0.1, 'the ripple starts on arrival');
  run(flow, arc.hold);
  assert.equal(flow.phase(arc).stage, 'fade');
  assert.equal(flow.arcs.length, 1);
  run(flow, arc.fade);
  assert.equal(flow.arcs.length, 0);
});

test('each line keeps its route as unit vectors, once', () => {
  const feed = scripted(), flow = new AttackFlow(feed, config);
  feed.queue.push(attack());
  flow.advance(10);
  const {path} = flow.arcs[0];
  assert.equal(path.length, (ROUTE_SEGMENTS + 1) * 4);
  for (let k = 0; k <= ROUTE_SEGMENTS; k++) assert.ok(Math.abs(Math.hypot(path[k * 4], path[k * 4 + 1], path[k * 4 + 2]) - 1) < 1e-12);
  assert.equal(path[3], 1);
  assert.equal(path[ROUTE_SEGMENTS * 4 + 3], 1);
});

test('never more than 200 lines, and the oldest past 150 are dim', () => {
  const feed = scripted(), flow = new AttackFlow(feed, config);
  for (let i = 0; i < 260; i++) feed.queue.push(attack());
  flow.advance(16);
  assert.equal(flow.arcs.length, MAX_ARCS);
  assert.equal(flow.arcs[0].id, 61); // the 60 oldest left
  assert.equal(flow.dim(0), true);
  assert.equal(flow.dim(MAX_ARCS - FADE_FROM - 1), true);
  assert.equal(flow.dim(MAX_ARCS - FADE_FROM), false);
});

test('a long stop advances one short step only: no burst of old lines', () => {
  const flow = new AttackFlow(new SimulatedFeed({...config, burst: {...config.burst, probability_per_second: 0}}, createRng(4)), config);
  flow.advance(60_000);
  assert.equal(flow.clock, MAX_STEP_MS);
  assert.ok(flow.arcs.length <= Math.ceil(config.rate_per_second[1] * MAX_STEP_MS / 1000) + 1);
  const before = flow.clock;
  flow.advance(0);
  assert.equal(flow.clock, before);
});

test('counts by type and by source region are simulated totals from 0', () => {
  const feed = scripted(), flow = new AttackFlow(feed, config);
  assert.ok(Object.values(flow.totals().counts).every(n => n === 0));
  feed.queue.push(attack('auth', 'asia'), attack('auth', 'asia'), attack('exploit', 'africa'));
  flow.advance(16);
  const {counts, regions} = flow.totals();
  assert.equal(counts.auth, 2);
  assert.equal(counts.exploit, 1);
  assert.equal(regions.asia, 2);
  assert.equal(regions.africa, 1);
});

test('turning the simulation off empties the map and keeps the totals', () => {
  const feed = scripted(), flow = new AttackFlow(feed, config);
  feed.queue.push(attack(), attack());
  flow.advance(16);
  flow.clear();
  assert.equal(flow.arcs.length, 0);
  assert.equal(flow.totals().counts.web, 2);
});

test('the load test keeps 200 lines without adding to the simulated totals', () => {
  const flow = new AttackFlow(new SimulatedFeed({...config, rate_per_second: [0, 0], burst: {...config.burst, probability_per_second: 0}}, createRng(6)), config);
  flow.setLoad(200);
  flow.advance(16);
  assert.equal(flow.arcs.length, MAX_ARCS);
  assert.ok(Object.values(flow.totals().counts).every(n => n === 0));
  flow.setLoad(0);
  for (let i = 0; i < 80; i++) flow.advance(MAX_STEP_MS);
  assert.equal(flow.arcs.length, 0);
});
