// P7-2 decision 2: an alert link opens the event list in the alert's minutes and source through event-screen keys, so the
// console filters chosen before the click stay and every other menu keeps them.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {alertHref, alertRange, alertRangeQuery, withoutAlertRange} from '../src/lib/alerts.js';
import {filterParams, parseFilters, withQuery} from '../src/lib/filters.js';

const T = 1794452460; // 2026-11-12 12:01:00 KST
const ALERT = {id: 'a000000000000001', first_seen: T + 1, last_seen: T + 1, src: '10.10.10.101', gid: '1', sid: '1000101'};
const BEFORE = '?range=7d&attacker=kali&src=10.10.10.100';
// What ConsoleLayout hands TopBar for its menu links (linkQuery).
const menuLink = (path, search) => withQuery(path, filterParams(parseFilters(search)));

test('the other menus keep the period and source chosen before the alert was clicked', () => {
  const link = new URL(alertHref(ALERT, BEFORE), 'http://x');
  assert.equal(link.pathname, '/console/events');
  assert.deepEqual(parseFilters(link.search), parseFilters(BEFORE));
  for (const path of ['/console', '/console/detections', '/console/firewall', '/console/attackers']) {
    assert.equal(menuLink(path, link.search), `${path}?range=7d&attacker=kali&src=10.10.10.100`);
  }
  // A one-second alert no longer becomes a one-second console filter.
  assert.equal(link.searchParams.get('earliest'), null);
  assert.equal(link.searchParams.get('latest'), null);
});

test('from a page without console filters (the intro) the menus stay on the default period', () => {
  const link = new URL(alertHref(ALERT, '?view=flat&trend=1h'), 'http://x');
  assert.equal(menuLink('/console/firewall', link.search), '/console/firewall');
  assert.deepEqual(alertRange(link.search), {earliest: String(T + 1), latest: String(T + 2), src: '10.10.10.101'});
});

test('the event list asks for the alert range; 해제 goes back to the filters chosen before', () => {
  const link = new URL(alertHref(ALERT, BEFORE), 'http://x');
  const range = alertRange(link.search);
  const query = new URLSearchParams(alertRangeQuery(parseFilters(link.search), range));
  assert.equal(query.get('earliest'), String(T + 1));
  assert.equal(query.get('latest'), String(T + 2));
  assert.equal(query.get('src'), '10.10.10.101');
  assert.equal(query.get('range'), null, 'a custom range, not the 7-day filter');
  assert.equal(query.get('attacker'), 'kali', 'the other filters still apply');
  const back = new URL(withoutAlertRange(link.search), 'http://x');
  assert.equal(alertRange(back.search), null);
  assert.equal(back.searchParams.get('alert'), null);
  assert.deepEqual(parseFilters(back.search), parseFilters(BEFORE));
  assert.equal(back.searchParams.get('source'), 'fiveeyes_ids');
});

test('a missing or broken range is no range', () => {
  assert.equal(alertRange(''), null);
  assert.equal(alertRange('?alert_from=10&alert_to=5'), null);
  assert.equal(alertRange('?alert_from=x&alert_to=5'), null);
});

test('paging and filter changes on the event screen keep the alert range; the alert center passes the page query', () => {
  const layout = readFileSync(new URL('../src/components/ConsoleLayout.jsx', import.meta.url), 'utf8');
  assert.ok(/ALERT_RANGE_KEYS\.map\(k => \[k, p\.get\(k\)/.test(layout), 'eventParams carries the alert range');
  const center = readFileSync(new URL('../src/components/AlertCenter.jsx', import.meta.url), 'utf8');
  assert.ok(center.includes('alertHref(alert, window.location.search)'));
});
