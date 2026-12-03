// 2026-12-03: the 차단 column of an MDR detection tells a block from an action its prevention policy had switched off.
// The collector stores blocked=true from the kill and quarantine flags alone; Falcon's pattern_disposition number says
// more. Its 256 bit is read as "policy off, action not taken": the console showed 'Policy disabled - Process not killed'
// for 272 (= 16 + 256) on the detection of 2026-12-02 12:08:11. That reading is not confirmed in the vendor's reference.
// Only the wording changes: what the collector stored and what Splunk holds are as they were.
import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {readFileSync} from 'node:fs';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {BLOCK_LABELS, BLOCKED_FILTER, POLICY_DISABLED_BIT, blockState, blockedLabel, isBlocked, policyDisabled} from '../src/lib/mdrDetections.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');

test('272 → 탐지만(정책 꺼짐), 16 → 차단, 0 → 탐지만', () => {
  assert.equal(blockedLabel('true', '272'), '탐지만(정책 꺼짐)');
  assert.equal(blockedLabel('true', '16'), '차단');
  assert.equal(blockedLabel('false', '0'), '탐지만');
  assert.deepEqual([isBlocked('true', '272'), isBlocked('true', '16'), isBlocked('false', '0')], [false, true, false]);
  assert.deepEqual([blockState('true', '272'), blockState('true', '16'), blockState('false', '0')], ['policy_disabled', 'blocked', 'detect_only']);
});

test('the policy-disabled bit is 256, wherever else the number has bits; a number or its text reads the same', () => {
  assert.equal(POLICY_DISABLED_BIT, 256);
  for (const on of [256, 272, 2304, 768, '272', ' 272 ', '2304']) assert.equal(policyDisabled(on), true, String(on));
  for (const off of [0, 16, 128, 255, 512, 528, 2048, 4096, '16', '0']) assert.equal(policyDisabled(off), false, String(off));
  assert.equal(blockedLabel(true, 272), '탐지만(정책 꺼짐)');
  assert.equal(blockedLabel('True', 2304), '탐지만(정책 꺼짐)', '2048 + 256');
  assert.equal(blockedLabel('true', '2048'), '차단');
  assert.equal(blockedLabel('true', '528'), '차단', '512 + 16: no 256');
});

test('without a readable number the stored flag decides, as before; a false flag is 탐지만 whatever the number', () => {
  for (const none of [undefined, null, '', 'x', '-272', '272.5', '0x110', true, {}]) {
    assert.equal(policyDisabled(none), false, String(none));
    assert.equal(blockedLabel('true', none), '차단', String(none));
  }
  assert.equal(blockedLabel('true'), '차단');
  assert.equal(blockedLabel('false', '256'), '탐지만');
  assert.equal(blockedLabel(undefined, '272'), '탐지만');
  assert.equal(isBlocked('false', '16'), false);
});

test('one wording for the screens and the ticket report (the server\'s rule is the same)', () => {
  assert.deepEqual(BLOCK_LABELS, {blocked: '차단', policy_disabled: '탐지만(정책 꺼짐)', detect_only: '탐지만'});
  const labels = read('../../backend/app/ticket_labels.py');
  assert.match(labels, /^MDR_POLICY_DISABLED_BIT = 256$/m);
  assert.match(labels, /^MDR_BLOCK = dict\(blocked='차단', policy_disabled='탐지만\(정책 꺼짐\)', detect_only='탐지만'\)$/m);
  assert.match(read('../../backend/app/ticket_report.py'), /labels\.mdr_block_text\(e\['detail'\]\)\) for e in verified\]/);
  // the list's search already gives the number to the screen, and the filter still asks for the stored flag
  assert.match(read('../../backend/app/queries_mdr.py'), /'detection_name', 'blocked', 'pattern_disposition', 'status',/);
  assert.deepEqual(BLOCKED_FILTER, [['all', '전체'], ['true', '차단'], ['false', '탐지만']]);
});

let server, DetailPanel, MdrCard, ConsoleContext;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  DetailPanel = (await server.ssrLoadModule('/src/pages/MdrDetectionsPage.jsx')).DetailPanel;
  MdrCard = (await server.ssrLoadModule('/src/components/MdrCard.jsx')).default;
  ConsoleContext = (await server.ssrLoadModule('/src/lib/console.js')).ConsoleContext;
});
after(() => server.close());
const screen = element => renderToStaticMarkup(createElement(ConsoleContext.Provider, {value: {auth: 'x', search: '', showToast: () => {}}}, element));
const ROW = {detection_key: 'c'.repeat(64), _time: 1796180891, hostname: 'HOST', severity_name: 'Medium', tactic: 'Execution', detection_name: 'Name', tickets: []};
const CASES = [['true', '272', '탐지만(정책 꺼짐)'], ['true', '16', '차단'], ['false', '0', '탐지만']];

test('the detection\'s detail: the 차단 field says which of the three it is', () => {
  for (const [blocked, pattern_disposition, text] of CASES) {
    const panel = screen(createElement(DetailPanel, {row: {...ROW, blocked, pattern_disposition}, auth: 'x', showToast: () => {}, search: '', onClose: () => {}}));
    assert.ok(panel.includes(`<div class="mdr-detail-field"><dt>차단</dt><dd class="mdr-wrap">${text}</dd></div>`), text);
  }
});

test('the list\'s row and the ticket\'s table: 차단 stands out, both kinds of 탐지만 are muted', () => {
  const page = read('../src/pages/MdrDetectionsPage.jsx');
  assert.match(page, /<td>\{isBlocked\(r\.blocked, r\.pattern_disposition\) \? '차단' : <span className="muted">\{blockedLabel\(r\.blocked, r\.pattern_disposition\)\}<\/span>\}<\/td>/);
  assert.match(page, /<DetailField label="차단" value=\{blockedLabel\(row\.blocked, row\.pattern_disposition\)\} \/>/);
  const detections = CASES.map(([blocked, pattern_disposition], i) => ({event_key: `mdr:${i}`, event_time: '2026-12-02T12:08:11+09:00', detail: {...ROW, blocked, pattern_disposition, detection_name: `Name ${i}`}}));
  const card = screen(createElement(MdrCard, {ticketId: 'FE-20261202-001', detections, alerts: [], editable: false, reload: () => {}}));
  const cells = [...card.matchAll(/<small class="mdr-detection-sub">Name (\d)<\/small><\/td><td>(.*?)<\/td>/g)].map(m => [m[1], m[2]]);
  assert.deepEqual(cells, [['0', '<span class="muted">탐지만(정책 꺼짐)</span>'], ['1', '차단'], ['2', '<span class="muted">탐지만</span>']]);
  // a ticket made before the number was kept in its snapshot shows what the stored flag says
  const old = screen(createElement(MdrCard, {ticketId: 'FE-20261202-001', detections: [{event_key: 'mdr:9', event_time: '2026-12-02T12:08:11+09:00', detail: {...ROW, blocked: 'true'}}], alerts: [], editable: false, reload: () => {}}));
  assert.ok(old.includes('</td><td>차단</td>'));
});
