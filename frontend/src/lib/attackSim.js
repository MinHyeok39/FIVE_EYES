/**
 * Simulated attacks for the intro map (P7-1 A). Display only: nothing here reaches a real-data panel, the backend or Splunk.
 * A source is a city name and a position; no IP address is ever made.
 *
 * Feed interface, shared with a later real feed (honeypot, P5):
 *   pull(seconds) -> [{type, from: {name, lon, lat, region}, to: {name, lon, lat, lab}}]
 * The map's flow pulls by its own clock, so a stopped clock (hidden tab, pause, simulation off) makes nothing.
 * A real feed replaces this class; the flow and the views stay as they are.
 */
export const TYPE_KEYS = ['recon', 'web', 'auth', 'exploit'];

/** Small seeded generator (mulberry32), so a test can replay the same stream. */
export function createRng(seed = 1) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const uniform = ([lo, hi], rng) => lo + (hi - lo) * rng();

function weighted(list, rng) {
  const total = list.reduce((sum, item) => sum + item.weight, 0);
  let pick = rng() * total;
  for (const item of list) {
    pick -= item.weight;
    if (pick < 0) return item;
  }
  return list[list.length - 1];
}

/** Refuses a config the map cannot use, so a bad edit fails at build test time and not on the screen. */
export function checkSimConfig(config) {
  const problems = [];
  const range = (r, name) => (Array.isArray(r) && r.length === 2 && r[0] >= 0 && r[0] <= r[1]) || problems.push(`${name}: [최소, 최대]`);
  range(config.rate_per_second, 'rate_per_second');
  range(config.burst?.count, 'burst.count');
  range(config.travel_seconds, 'travel_seconds');
  if (!(config.burst?.probability_per_second >= 0 && config.burst.probability_per_second <= 1)) problems.push('burst.probability_per_second: 0~1');
  if (!(config.burst?.seconds > 0)) problems.push('burst.seconds > 0');
  for (const key of ['ripple_seconds', 'hold_seconds', 'fade_seconds']) if (!(config[key] > 0)) problems.push(`${key} > 0`);
  for (const key of TYPE_KEYS) {
    if (!(config.type_ratio?.[key] >= 0)) problems.push(`type_ratio.${key}`);
    if (!/^#[0-9A-F]{6}$/i.test(config.types?.[key]?.color || '')) problems.push(`types.${key}.color`);
  }
  for (const [name, list] of [['sources', config.sources], ['destinations', config.destinations]]) {
    if (!Array.isArray(list) || !list.length) problems.push(`${name}: 비어 있음`);
    for (const p of list || []) {
      if (!(Math.abs(p.lat) <= 90 && Math.abs(p.lon) <= 180 && p.weight > 0 && p.name)) problems.push(`${name}: ${p.name || '?'}`);
      if (Object.keys(p).some(k => /ip|addr/i.test(k))) problems.push(`${name}: ${p.name} — 주소 필드는 쓰지 않음`);
    }
  }
  for (const p of config.sources || []) if (!config.regions?.[p.region]) problems.push(`sources: ${p.name} — 없는 region ${p.region}`);
  if (problems.length) throw new Error('attackSim.json 설정 오류: ' + problems.join(', '));
  return config;
}

const place = ({name, lon, lat, region, lab}) => ({name, lon, lat, ...(region ? {region} : {}), ...(lab ? {lab: true} : {})});

export class SimulatedFeed {
  constructor(config, rng = Math.random) {
    this.config = checkSimConfig(config);
    this.rng = rng;
    const total = TYPE_KEYS.reduce((sum, k) => sum + config.type_ratio[k], 0);
    let edge = 0;
    this.typeEdges = TYPE_KEYS.map(k => [k, (edge += config.type_ratio[k] / total)]);
    this.rate = uniform(config.rate_per_second, rng);
    this.secondLeft = 1;
    this.carry = 0;
    this.bursts = [];
  }

  pickType() {
    const x = this.rng();
    return (this.typeEdges.find(([, end]) => x < end) || this.typeEdges[this.typeEdges.length - 1])[0];
  }

  /** One attack. A burst passes its city; otherwise the source is drawn by weight. Source and target are never the same place. */
  make(source) {
    const from = source || weighted(this.config.sources, this.rng);
    let to = weighted(this.config.destinations, this.rng);
    if (to.lon === from.lon && to.lat === from.lat) to = this.config.destinations.find(d => d.lab) || this.config.destinations[0];
    return {type: this.pickType(), from: place(from), to: place(to)};
  }

  pull(seconds) {
    const out = [];
    if (!(seconds > 0)) return out;
    const {rate_per_second: rate, burst} = this.config;
    // A new rate each simulated second, between the configured bounds.
    this.secondLeft -= seconds;
    while (this.secondLeft <= 0) {
      this.secondLeft += 1;
      this.rate = uniform(rate, this.rng);
    }
    this.carry += this.rate * seconds;
    while (this.carry >= 1) {
      this.carry -= 1;
      out.push(this.make());
    }
    if (this.rng() < burst.probability_per_second * seconds) {
      const count = Math.round(uniform(burst.count, this.rng));
      this.bursts.push({source: weighted(this.config.sources, this.rng), left: count, rate: count / burst.seconds, carry: 0});
    }
    for (const b of this.bursts) {
      b.carry += b.rate * seconds;
      while (b.carry >= 1 && b.left > 0) {
        b.carry -= 1;
        b.left -= 1;
        out.push(this.make(b.source));
      }
    }
    this.bursts = this.bursts.filter(b => b.left > 0);
    return out;
  }
}
