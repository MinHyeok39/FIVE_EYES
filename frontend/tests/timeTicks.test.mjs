// 10-10: trend chart ticks on whole KST clock boundaries, evenly spaced, for the console's ranges.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {DATE_LABEL_GAP_PX, LABEL_GAP_PX, TICK_CANDIDATES, bucketSpan, bucketStart, tickLabel, tickStep, timeTicks} from '../src/lib/timeTicks.js';

// Buckets the way the API makes them (analytics.fill_buckets): every span from floor(earliest) to floor(latest).
const buckets = (now, seconds, span) => {
  const out = [];
  for (let t = Math.floor((now - seconds) / span) * span; t <= Math.floor(now / span) * span; t += span) out.push(t);
  return out;
};
const kst = t => new Date((t + 9 * 3600) * 1000).toISOString().slice(5, 16).replace('T', ' ');
const gaps = ticks => new Set(ticks.slice(1).map((t, i) => t - ticks[i]));
const NOW = Date.UTC(2026, 10, 12, 6, 16, 23) / 1000; // 2026-11-12 15:16:23 KST

test('1 hour of 1-minute buckets: every 15 minutes on :00 :15 :30 :45', () => {
  const ticks = timeTicks(buckets(NOW, 3600, 60));
  assert.deepEqual(ticks.map(kst), ['11-12 14:30', '11-12 14:45', '11-12 15:00', '11-12 15:15']);
  assert.deepEqual([...gaps(ticks)], [900]);
});

test('24 hours of hourly buckets: every 6 hours on 00 06 12 18 KST', () => {
  const ticks = timeTicks(buckets(NOW, 86400, 3600));
  assert.deepEqual(ticks.map(kst), ['11-11 18:00', '11-12 00:00', '11-12 06:00', '11-12 12:00']);
  assert.deepEqual([...gaps(ticks)], [21600]);
});

test('7 days of hourly buckets: every day at 00:00 KST', () => {
  const ticks = timeTicks(buckets(NOW, 7 * 86400, 3600));
  assert.equal(ticks.length, 7);
  assert.ok(ticks.every(t => kst(t).endsWith('00:00')));
  assert.deepEqual([...gaps(ticks)], [86400]);
});

test('the console 6h range (5-minute buckets) gets hourly ticks; spans pick the step', () => {
  const ticks = timeTicks(buckets(NOW, 6 * 3600, 300));
  assert.ok(ticks.every(t => kst(t).endsWith(':00')));
  assert.deepEqual([...gaps(ticks)], [3600]);
  assert.equal(tickStep(0, 7200), 900);
  assert.equal(tickStep(0, 7201), 3600);
  assert.equal(tickStep(0, 2 * 86400), 21600);
  assert.equal(tickStep(0, 2 * 86400 + 1), 86400);
});

test('one bucket or none is left as it is', () => {
  assert.deepEqual(timeTicks([]), []);
  assert.deepEqual(timeTicks([NOW]), [NOW]);
});

// Edge cases (10-10 decision): both ends on a boundary, an empty period, and days counted from KST midnight.
test('a window starting and ending exactly on boundaries gets both ends as ticks', () => {
  const start = Date.UTC(2026, 10, 12, 5, 0, 0) / 1000; // 14:00 KST
  const times = [];
  for (let t = start; t <= start + 3600; t += 60) times.push(t);
  assert.deepEqual(timeTicks(times).map(kst), ['11-12 14:00', '11-12 14:15', '11-12 14:30', '11-12 14:45', '11-12 15:00']);
  const day = Date.UTC(2026, 10, 10, 15, 0, 0) / 1000; // 11-11 00:00 KST
  const hours = [];
  for (let t = day; t <= day + 86400; t += 3600) hours.push(t);
  assert.deepEqual(timeTicks(hours).map(kst), ['11-11 00:00', '11-11 06:00', '11-11 12:00', '11-11 18:00', '11-12 00:00']);
});

test('an empty period (all buckets 0) gets the same ticks: they follow the bucket times, not the counts', () => {
  const rows = buckets(NOW, 86400, 3600).map(t => ({t, total: 0}));
  assert.deepEqual(timeTicks(rows.map(r => r.t)), timeTicks(buckets(NOW, 86400, 3600)));
  assert.equal(timeTicks(rows.map(r => r.t)).length, 4);
});

test('7 days: the day ticks are KST midnight (15:00 UTC), not UTC midnight', () => {
  const ticks = timeTicks(buckets(NOW, 7 * 86400, 3600));
  assert.ok(ticks.every(t => new Date(t * 1000).getUTCHours() === 15));
  assert.ok(ticks.every(t => (t + 9 * 3600) % 86400 === 0));
  assert.equal(kst(ticks[0]), '11-06 00:00');
  assert.equal(kst(ticks.at(-1)), '11-12 00:00');
});

// P7-2: the same rules drawn in Charts.jsx for the intro and the console — labels, narrow charts, and charts that make
// their own buckets (attack rhythm).
const at = (month, day, hour, minute = 0) => Date.UTC(2026, month - 1, day, hour - 9, minute) / 1000; // KST wall clock
const range = (from, to, span) => Array.from({length: (to - from) / span + 1}, (_, i) => from + i * span);
const labels = (times, minStep = 0) => {
  const step = tickStep(times[0], times.at(-1), minStep);
  return timeTicks(times, minStep).map(t => tickLabel(t, step));
};

test('labels: HH:mm within a day, the date at KST midnight and at a day step', () => {
  // The window that drew 14:28 / 14:43 / 14:58 / 15:16 before.
  assert.deepEqual(labels(range(at(11, 12, 14, 16), at(11, 12, 15, 16), 60)), ['14:30', '14:45', '15:00', '15:15']);
  assert.deepEqual(labels(range(at(11, 11, 10), at(11, 12, 10), 3600)), ['12:00', '18:00', '11/12', '06:00']);
  assert.deepEqual(labels(range(at(11, 5, 10), at(11, 12, 10), 3600)), ['11/06', '11/07', '11/08', '11/09', '11/10', '11/11', '11/12']);
});

test('with a width: the densest candidate that keeps about 80 px between clock labels, 55 px of axis between date labels', () => {
  const hour = range(at(11, 12, 14, 16), at(11, 12, 15, 16), 60);
  const day = range(at(11, 11, 10), at(11, 12, 10), 3600);
  const week = range(at(11, 5, 10), at(11, 12, 10), 3600);
  const plot = width => width - 44 - 10; // the chart's width less the value axis and recharts' margins
  // The intro chart (456 px): 24 hours stays at 6 hours; the week keeps one label a day (4th round: date labels need ~60 px
  // of chart width, 55 px of axis), 7 of them; at 318 px the week takes 2 days.
  assert.deepEqual([hour, day, week].map(t => tickStep(t[0], t.at(-1), plot(456))), [900, 21600, 86400]);
  assert.deepEqual(labels(week, plot(456)), ['11/06', '11/07', '11/08', '11/09', '11/10', '11/11', '11/12']);
  // 5th round (90→80): the dashboard threat-trend chart (402 px) draws 6-hour labels over 24 hours, four of them,
  // where the 90 px gap gave only two 12-hour labels.
  assert.equal(tickStep(day[0], day.at(-1), plot(402)), 21600);
  assert.deepEqual(labels(day, plot(402)), ['12:00', '18:00', '11/12', '06:00']);
  assert.equal(tickStep(week[0], week.at(-1), plot(318)), 86400 * 2);
  assert.deepEqual([hour, day].map(t => tickStep(t[0], t.at(-1), plot(318))), [1800, 43200]);
  // The attack rhythm and firewall session trend at 1920 (1,807 px): about 2 hours for 24 hours.
  assert.deepEqual([hour, day, week].map(t => tickStep(t[0], t.at(-1), plot(1807))), [300, 7200, 86400]);
  assert.deepEqual(labels(day, plot(1807)), ['10:00', '12:00', '14:00', '16:00', '18:00', '20:00', '22:00', '11/12', '02:00', '04:00', '06:00', '08:00', '10:00']);
  for (const times of [hour, day, week]) {
    const span = times.at(-1) - times[0];
    const steps = TICK_CANDIDATES.find(([upTo]) => span <= upTo)[1];
    // Clock labels need 80 px; only date labels (the week) take the smaller gap.
    const least = steps[0] >= 86400 ? DATE_LABEL_GAP_PX : LABEL_GAP_PX;
    for (const width of [300, 318, 456, 700, 1000, 1807]) {
      const step = tickStep(times[0], times.at(-1), plot(width));
      const gap = px => (px / span) * plot(width);
      const denser = steps[steps.indexOf(step) - 1];
      assert.ok(gap(step) >= least || step === steps.at(-1), `${span}s at ${width}px: ${step}`);
      assert.ok(denser === undefined || gap(denser) < least, `${span}s at ${width}px: ${denser} would fit too`);
      assert.deepEqual([...gaps(timeTicks(times, plot(width)))], [step], 'equal gaps');
    }
  }
  // The candidates the decision lists.
  assert.deepEqual(TICK_CANDIDATES.map(([, steps]) => steps), [[300, 600, 900, 1800], [900, 1800, 3600, 7200, 10800], [3600, 7200, 10800, 21600, 43200], [86400, 172800]]);
  assert.deepEqual([LABEL_GAP_PX, DATE_LABEL_GAP_PX], [80, 55]);
});

test('own buckets (attack rhythm) start on KST boundaries, so day ticks exist and stay even', () => {
  assert.equal(bucketSpan(300, 120), 60);
  assert.equal(bucketSpan(5 * 3600, 120), 300);
  assert.equal(bucketSpan(200 * 86400, 120), 2 * 86400);
  const earliest = at(11, 3, 13, 7), latest = at(11, 12, 15, 16); // about 9 days → 2-hour buckets
  const span = bucketSpan(latest - earliest, 120);
  assert.equal(span, 7200);
  const times = range(bucketStart(earliest, span), bucketStart(latest, span), span);
  assert.ok(times.length <= 121);
  const ticks = timeTicks(times);
  assert.deepEqual(ticks.map(kst), ['11-04 00:00', '11-05 00:00', '11-06 00:00', '11-07 00:00', '11-08 00:00', '11-09 00:00', '11-10 00:00', '11-11 00:00', '11-12 00:00']);
  assert.deepEqual([...gaps(ticks)], [86400]);
  // 2-hour buckets counted from UTC midnight sit on odd KST hours and would never meet a KST midnight.
  assert.deepEqual(timeTicks(range(Math.floor(earliest / span) * span, latest, span)), []);
});
