// P7-1: ?map=globe|flat keeps the view like the console filters, ?trend=1h|24h|7d the trend period (10-7), ?perf=1 shows the load test; none goes to the console.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {DEFAULT_TREND, mapViewOf, perfOn, trendLabel, trendRangeOf, withMapView, withTrendRange, withoutIntroKeys} from '../src/lib/mapQuery.js';

test('the view is globe unless the URL says flat', () => {
  assert.equal(mapViewOf(''), 'globe');
  assert.equal(mapViewOf('?map=flat'), 'flat');
  assert.equal(mapViewOf('?map=globe&range=7d'), 'globe');
  assert.equal(mapViewOf('?map=<script>'), 'globe');
});

test('setting the view keeps every other key', () => {
  assert.equal(withMapView('?range=7d&attacker=kali', 'flat'), '?range=7d&attacker=kali&map=flat');
  assert.equal(withMapView('?map=flat&range=7d', 'globe'), '?map=globe&range=7d');
  assert.equal(withMapView('', 'flat'), '?map=flat');
});

test('the console link drops only the intro keys', () => {
  assert.equal(withoutIntroKeys('?map=flat&perf=1&range=7d'), '?range=7d');
  assert.equal(withoutIntroKeys('?trend=7d&range=24h&attacker=kali'), '?range=24h&attacker=kali');
  assert.equal(withoutIntroKeys('?map=flat'), '');
  assert.equal(withoutIntroKeys(''), '');
});

test('the load test shows only with perf=1', () => {
  assert.equal(perfOn('?perf=1'), true);
  assert.equal(perfOn('?perf=0'), false);
  assert.equal(perfOn('?map=flat'), false);
});

// 10-7: the two trend charts take 1h, 24h or 7d from ?trend=; anything else is 24h. The console's own range is a separate key.
test('the trend period is 1h, 24h or 7d, 24h otherwise, and leaves the other keys alone', () => {
  assert.equal(DEFAULT_TREND, '24h');
  assert.equal(trendRangeOf(''), '24h');
  for (const r of ['1h', '24h', '7d']) assert.equal(trendRangeOf('?trend=' + r), r);
  for (const bad of ['6h', '30d', '7D', '', '<x>']) assert.equal(trendRangeOf('?trend=' + bad), '24h');
  assert.equal(trendRangeOf('?range=7d'), '24h', 'the console range is not the trend period');
  assert.equal(withTrendRange('?map=flat&range=7d', '1h'), '?map=flat&range=7d&trend=1h');
  assert.equal(trendLabel('7d'), '최근 7일');
  assert.equal(trendLabel('1h'), '최근 1시간');
  assert.equal(trendLabel('bogus'), '최근 24시간');
});

// 15:2x: a wrong ?trend= is shown as 24h, and the address is corrected to say so (replace, no new history entry).
import {trendFix} from '../src/lib/mapQuery.js';

test('only a wrong trend value is corrected in the address, keeping the other keys', () => {
  assert.equal(trendFix('?trend=abc'), '?trend=24h');
  assert.equal(trendFix('?map=flat&trend=abc&range=7d'), '?map=flat&trend=24h&range=7d');
  assert.equal(trendFix('?trend='), '?trend=24h');
  assert.equal(trendFix('?trend=6h'), '?trend=24h', 'the console range 6h is not a trend period');
  for (const ok of ['?trend=1h', '?trend=24h', '?trend=7d', '', '?map=flat', '?range=abc']) assert.equal(trendFix(ok), null, ok);
});
