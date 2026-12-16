import {geoDistance, geoInterpolate} from 'd3-geo';
import {TYPE_KEYS} from './attackSim.js';
import {MAX_ARCS, routeVectors} from './globeMath.js';

// Older lines past this many dim first, then leave at MAX_ARCS (design directive 3-2).
export const FADE_FROM = 150;
// One step never covers more than this: after a stop the flow goes on, it does not come back as a burst.
export const MAX_STEP_MS = 250;
const LOAD_TRAVEL_MS = 6000;

/**
 * The simulated attack flow both map views read. It lives as long as the intro, so switching between globe and flat
 * map continues the same flow. Its clock moves only when the map runs. Counts are simulated and start from 0 on reload.
 *
 * An attack is a line (P7-1 directive 10-4): it grows from the source to the target over its travel time, stays whole
 * for hold_seconds, then fades over fade_seconds. A ripple marks the arrival.
 */
export class AttackFlow {
  constructor(feed, config) {
    this.feed = feed;
    this.config = config;
    this.counts = Object.fromEntries(TYPE_KEYS.map(k => [k, 0]));
    this.regions = Object.fromEntries(Object.keys(config.regions).map(k => [k, 0]));
    this.arcs = [];
    this.clock = 0;
    this.nextId = 1;
    this.load = 0;
  }

  advance(ms) {
    if (!(ms > 0)) return;
    const step = Math.min(ms, MAX_STEP_MS);
    this.clock += step;
    for (const attack of this.feed.pull(step / 1000)) this.add(attack);
    this.fillLoad();
    this.prune();
  }

  /** counted=false is the load test's filler: it shows on the map but never adds to the simulated totals. */
  add(attack, travelMs, counted = true) {
    if (counted) {
      this.counts[attack.type] += 1;
      if (attack.from.region in this.regions) this.regions[attack.from.region] += 1;
    }
    const from = [attack.from.lon, attack.from.lat], to = [attack.to.lon, attack.to.lat];
    const distance = geoDistance(from, to), route = geoInterpolate(from, to);
    const [lo, hi] = this.config.travel_seconds;
    const arc = {
      id: this.nextId++, type: attack.type, color: this.config.types[attack.type].color, from, to, distance, route,
      path: routeVectors(route, distance), born: this.clock, travel: travelMs ?? (lo + ((hi - lo) * distance) / Math.PI) * 1000,
      hold: this.config.hold_seconds * 1000, fade: this.config.fade_seconds * 1000, ripple: this.config.ripple_seconds * 1000,
    };
    this.arcs.push(arc);
    return arc;
  }

  prune() {
    this.arcs = this.arcs.filter(a => this.clock < a.born + a.travel + a.hold + a.fade);
    if (this.arcs.length > MAX_ARCS) this.arcs.splice(0, this.arcs.length - MAX_ARCS);
  }

  /** Keeps at least n lines on the map (the ?perf=1 load test). 0 turns it off. */
  setLoad(n) {
    this.load = Math.max(0, Math.min(MAX_ARCS, n | 0));
  }

  fillLoad() {
    while (this.load && this.arcs.length < this.load) this.add(this.feed.make(), LOAD_TRAVEL_MS, false);
  }

  /** Simulation off: the map empties. The totals stay where they were. */
  clear() {
    this.arcs = [];
  }

  /**
   * Where a line is: stage grow (t = share drawn), hold or fade (t = 0..1 of that stage).
   * ripple is 0..1 while the arrival ripple shows, otherwise null.
   */
  phase(arc) {
    const age = this.clock - arc.born, after = age - arc.travel;
    const ripple = after >= 0 && after < arc.ripple ? after / arc.ripple : null;
    if (after < 0) return {stage: 'grow', t: Math.max(0, age / arc.travel), ripple};
    if (after < arc.hold) return {stage: 'hold', t: after / arc.hold, ripple};
    return {stage: 'fade', t: Math.min(1, (after - arc.hold) / arc.fade), ripple};
  }

  /** The oldest lines past FADE_FROM are drawn dim. index is the line's place in this.arcs, oldest first. */
  dim(index) {
    return index < this.arcs.length - FADE_FROM;
  }

  totals() {
    return {counts: {...this.counts}, regions: {...this.regions}};
  }
}
