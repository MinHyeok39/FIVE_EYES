// P7-2 dashboard threat type donut: grouping above eight types. The time axis tests are in timeTicks.test.mjs.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {REST_COLOR, anomalySpans, rhythm, typeSlices} from '../src/lib/consoleCharts.js';
import {readFileSync} from 'node:fs';
import {TYPE_COLORS} from '../src/lib/format.js';

const dist = pairs => pairs.map(([type, count]) => ({type, count}));

test('up to six types: one slice each, most first', () => {
  const six = dist([['XSS', 5], ['SQL Injection', 40], ['기타', 2], ['Brute Force', 9], ['Scan / Recon', 120], ['Exploit (CVE)', 1]]);
  const slices = typeSlices(six);
  assert.deepEqual(slices.map(s => s.type), ['Scan / Recon', 'SQL Injection', 'Brute Force', 'XSS', '기타', 'Exploit (CVE)']);
  assert.ok(slices.every(s => !s.members));
});

const EIGHT = [['Scan / Recon', 300], ['SQL Injection', 120], ['XSS', 60], ['Protocol Anomaly', 40], ['Brute Force', 30],
  ['기타', 7], ['Exploit (CVE)', 2], ['RFI / Command Injection', 1]];

test('eight types: still one slice each, no "나머지" (the list showed five and "나머지 3개" for these before)', () => {
  const eight = dist(EIGHT);
  const slices = typeSlices(eight);
  assert.deepEqual(slices.map(s => s.type), EIGHT.map(([type]) => type));
  assert.deepEqual(slices.map(s => s.count), EIGHT.map(([, count]) => count));
  assert.ok(slices.every(s => !s.members && !s.label));
});

test('nine types is where grouping starts: the first seven, then "나머지 2개"', () => {
  const nine = dist([...EIGHT, ['SSRF', 50]]);
  const slices = typeSlices(nine);
  assert.equal(slices.length, 8);
  assert.deepEqual(slices.slice(0, 7).map(s => s.type), ['Scan / Recon', 'SQL Injection', 'XSS', 'SSRF', 'Protocol Anomaly', 'Brute Force', '기타']);
  assert.equal(slices[7].label, '나머지 2개');
  assert.deepEqual(slices[7].members, dist([['Exploit (CVE)', 2], ['RFI / Command Injection', 1]]));
});

test('above eight types: the first seven, then "나머지 N개" holding the rest, the existing 기타 type among them', () => {
  const ten = dist([['Scan / Recon', 300], ['SQL Injection', 120], ['XSS', 60], ['SSRF', 50], ['Protocol Anomaly', 40], ['Brute Force', 30], ['SSTI', 20],
    ['기타', 7], ['Exploit (CVE)', 2], ['RFI / Command Injection', 1]]);
  const slices = typeSlices(ten);
  assert.equal(slices.length, 8);
  assert.deepEqual(slices.slice(0, 7).map(s => s.type), ['Scan / Recon', 'SQL Injection', 'XSS', 'SSRF', 'Protocol Anomaly', 'Brute Force', 'SSTI']);
  const rest = slices[7];
  assert.equal(rest.type, null);
  assert.equal(rest.label, '나머지 3개');
  assert.equal(rest.count, 10);
  assert.deepEqual(rest.members, dist([['기타', 7], ['Exploit (CVE)', 2], ['RFI / Command Injection', 1]]));
  // Nothing is lost or counted twice.
  assert.equal(slices.reduce((a, s) => a + s.count, 0), ten.reduce((a, x) => a + x.count, 0));
});

test('the grouped slice never takes the 기타 name or colour', () => {
  const nine = dist([['기타', 500], ['A', 8], ['B', 7], ['C', 6], ['D', 5], ['E', 4], ['F', 3], ['G', 2], ['H', 1]]);
  const slices = typeSlices(nine);
  assert.equal(slices[0].type, '기타');
  assert.equal(slices[7].label, '나머지 2개');
  assert.ok(!Object.values(TYPE_COLORS).includes(REST_COLOR));
});

test('the overview draws the donut and the list from the same slices, with the default of eight', () => {
  const page = readFileSync(new URL('../src/pages/OverviewPage.jsx', import.meta.url), 'utf8');
  const body = page.slice(page.indexOf('function TypeDonut('), page.indexOf('export function DataQuality('));
  assert.match(body, /const slices = typeSlices\(distribution\)\.map\(/);
  assert.match(body, /<Donut items=\{slices\} size=\{DONUT\} \/>/);
  assert.match(body, /\{slices\.map\(s => \{/);
  assert.equal(typeSlices(dist(EIGHT)).length, 8);
});

test('ties keep a fixed order, zero counts are left out, the input is not reordered', () => {
  const input = dist([['b', 3], ['a', 3], ['zero', 0]]);
  assert.deepEqual(typeSlices(input).map(s => s.type), ['a', 'b']);
  assert.deepEqual(input.map(x => x.type), ['b', 'a', 'zero']);
});

// Decision 6: the attack rhythm's KST buckets against the e2d1ae8 way (span a whole minute count, counted from UTC),
// fed the same timeline answer (the API's shape: one point per minute, type and index, count). No search.
const atKst = (month, day, hour, minute = 0) => Date.UTC(2026, month - 1, day, hour - 9, minute) / 1000;
function rhythmBefore(lanes, earliest, latest) {
  const span = Math.max(60, Math.ceil((latest - earliest) / 120 / 60) * 60), buckets = new Map();
  for (let t = Math.floor(earliest / span) * span; t <= latest; t += span) buckets.set(t, {t});
  lanes.forEach(l => {
    const minutes = new Map();
    l.points.forEach(p => minutes.set(p.t, (minutes.get(p.t) || 0) + p.count));
    minutes.forEach((n, t) => {
      const b = buckets.get(Math.floor(t / span) * span);
      if (b) b[l.id] = Math.max(b[l.id] || 0, n);
    });
  });
  return [...buckets.values()];
}
function timelineAnswer(id, earliest, latest, seed) {
  let x = seed;
  const next = () => (x = (x * 1103515245 + 12345) % 2147483648) / 2147483648;
  const points = [];
  for (let t = Math.floor(earliest / 60) * 60; t <= latest; t += 60) {
    if (next() < 0.35) points.push({t, type: 'SQL Injection', index: 'fiveeyes_ids', count: 1 + Math.floor(next() * 30)});
    if (next() < 0.2) points.push({t, type: '-', index: 'fiveeyes_fw', count: 1 + Math.floor(next() * 5)});
  }
  return {attacker: id, span: 60, earliest, latest, points};
}
const lanesOf = (earliest, latest) => ['kali', 'artex'].map((id, i) => ({id, points: timelineAnswer(id, earliest, latest, 7 + i).points}));
const barSum = (bars, id) => bars.reduce((a, b) => a + (b[id] || 0), 0);
const peak = (bars, id) => Math.max(...bars.map(b => b[id] || 0));

test('attack rhythm 11/12 09:00–12:00: the KST buckets are the old buckets, so every bar and every bar total is the same', () => {
  const earliest = atKst(11, 12, 9), latest = atKst(11, 12, 12);
  const lanes = lanesOf(earliest, latest);
  const now = rhythm(lanes, earliest, latest), before = rhythmBefore(lanes, earliest, latest);
  assert.deepEqual(now, before);
  for (const id of ['kali', 'artex']) assert.equal(barSum(now, id), barSum(before, id));
  assert.equal(now[1].t - now[0].t, 120);
});

test('attack rhythm over 24 hours: 15-minute KST buckets instead of 12-minute ones; no minute is lost and the peak is the same', () => {
  const earliest = atKst(11, 11, 12, 7), latest = atKst(11, 12, 12, 7);
  const lanes = lanesOf(earliest, latest);
  const now = rhythm(lanes, earliest, latest), before = rhythmBefore(lanes, earliest, latest);
  assert.equal(now[1].t - now[0].t, 900);
  assert.equal(before[1].t - before[0].t, 720);
  for (const l of lanes) {
    // Bars are the busiest minute of each bucket, so their total depends on the bucket size; the peak does not.
    assert.equal(peak(now, l.id), peak(before, l.id));
    const minutes = new Map();
    l.points.forEach(p => minutes.set(p.t, (minutes.get(p.t) || 0) + p.count));
    for (const [t, n] of minutes) {
      const bar = now.find(b => b.t <= t && t < b.t + 900);
      assert.ok(bar && bar[l.id] >= n, `minute ${t} is inside a bar at least its size`);
    }
  }
});

// 4th round, plan A: the known anomaly period (rules.yaml, /api/filters) is shaded on the console's time charts.
const PERIOD = {id: 'fw1_promiscuous', label: 'FW1 무차별 모드', start: atKst(11, 11, 16), end: atKst(11, 12, 16, 16), text: '…'};
const steps = (from, to, span) => Array.from({length: (to - from) / span + 1}, (_, i) => from + i * span);

test('anomaly band: snapped to the buckets that hold its start and end, cut to the chart', () => {
  const week = steps(atKst(11, 5, 17), atKst(11, 12, 17), 3600);
  assert.deepEqual(anomalySpans(week, [PERIOD]), [{id: PERIOD.id, label: PERIOD.label, text: '…', x1: atKst(11, 11, 16), x2: atKst(11, 12, 16)}]);
  const day = steps(atKst(11, 11, 17), atKst(11, 12, 17), 3600); // starts inside the period
  assert.deepEqual(anomalySpans(day, [PERIOD]).map(m => [m.x1, m.x2]), [[atKst(11, 11, 17), atKst(11, 12, 16)]]);
  const hour = steps(atKst(11, 12, 15, 50), atKst(11, 12, 16, 50), 60);
  assert.deepEqual(anomalySpans(hour, [PERIOD]).map(m => [m.x1, m.x2]), [[atKst(11, 12, 15, 50), atKst(11, 12, 16, 15)]]);
  const fiveMin = steps(atKst(11, 11, 15, 7), atKst(11, 11, 17, 7), 300).map(t => t - 7 * 60); // buckets on 5-minute edges
  assert.equal(anomalySpans(fiveMin, [PERIOD])[0].x1, atKst(11, 11, 16));
});

test('anomaly band: none when the chart shows none of it, or there is no period', () => {
  assert.deepEqual(anomalySpans(steps(atKst(11, 12, 16, 16), atKst(11, 12, 17, 16), 60), [PERIOD]), []);
  assert.deepEqual(anomalySpans(steps(atKst(11, 10, 10), atKst(11, 11, 15), 3600), [PERIOD]), []);
  assert.deepEqual(anomalySpans(steps(atKst(11, 12, 10), atKst(11, 12, 11), 60), undefined), []);
  assert.deepEqual(anomalySpans([atKst(11, 12, 10)], [PERIOD]), []);
});

test('the four console time charts get the periods, the intro does not, and the data quality line names them', () => {
  const read = file => readFileSync(new URL(file, import.meta.url), 'utf8');
  for (const page of ['OverviewPage', 'DetectionsPage', 'FirewallPage', 'AttackersPage']) {
    assert.equal(read(`../src/pages/${page}.jsx`).split('marks={options?.anomaly_periods}').length - 1, 1, page);
  }
  assert.ok(!read('../src/pages/IntroPage.jsx').includes('marks='));
  assert.ok(read('../src/pages/OverviewPage.jsx').includes('<b>이상 구간</b> {a.text}'));
});
