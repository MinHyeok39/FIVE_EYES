// 10-10: trend chart ticks on whole KST clock boundaries, evenly spaced, for the console's ranges.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {tickStep, timeTicks} from '../src/lib/timeTicks.js';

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
