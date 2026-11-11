// P7-1 A: ?map=globe|flat keeps the view like the console filters; ?perf=1 shows the load test; neither goes to the console.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {mapViewOf, perfOn, withMapView, withoutIntroKeys} from '../src/lib/mapQuery.js';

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
  assert.equal(withoutIntroKeys('?map=flat'), '');
  assert.equal(withoutIntroKeys(''), '');
});

test('the load test shows only with perf=1', () => {
  assert.equal(perfOn('?perf=1'), true);
  assert.equal(perfOn('?perf=0'), false);
  assert.equal(perfOn('?map=flat'), false);
});
