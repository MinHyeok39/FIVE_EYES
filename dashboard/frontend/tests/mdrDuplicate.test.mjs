// D8 (2026-11-19): MDR duplicate tickets. A detection already on a ticket shows it and cannot be added again; before a new
// ticket the screen asks for tickets made from another detection of the same host and name, and only warns.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {LINKED_NOTE, createStep, firstAddable, linkedText, linkedTickets, similarChoices, similarHeading} from '../src/lib/mdrDetections.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const OPEN = {id: 'FE-20261119-002', status: 'investigating', title: 'TESTHOST1 · Defense Evasion via X', detections: 1, last_detection_time: '2026-11-19T10:00:00+09:00'};
const CLOSED = {id: 'FE-20261118-001', status: 'closed', title: 'TESTHOST1 · Defense Evasion via X', detections: 2, last_detection_time: '2026-11-18T13:03:01+09:00'};

test('linked tickets: none, one, more', () => {
  assert.deepEqual(linkedTickets({}), []);
  assert.deepEqual(linkedTickets({tickets: null}), []);
  assert.equal(linkedText([]), '');
  assert.equal(linkedText([{id: 'FE-1'}]), 'FE-1 연결됨');
  assert.equal(linkedText([{id: 'FE-1'}, {id: 'FE-2'}, {id: 'FE-3'}]), 'FE-1 외 2건 연결됨');
  assert.match(LINKED_NOTE, /\[티켓 생성\]·\[기존 티켓에 추가\]/);
});

test('after the check: no candidate creates at once, any candidate asks first', () => {
  assert.equal(createStep({candidates: []}), 'create');
  assert.equal(createStep({}), 'create');
  assert.equal(createStep({candidates: [CLOSED]}), 'confirm');
});

test('dialog rows: a closed ticket cannot be picked (reopen first); the first open one is picked', () => {
  const rows = similarChoices([CLOSED, OPEN]);
  assert.deepEqual(rows.map(r => [r.id, r.canAdd, r.note]), [[CLOSED.id, false, '종결 — 재개 후 추가'], [OPEN.id, true, '']]);
  assert.equal(firstAddable([CLOSED, OPEN]), OPEN.id);
  assert.equal(firstAddable([CLOSED]), '');
  assert.equal(similarHeading(2, 7), '같은 단말·같은 탐지명으로 만든 티켓이 2건 있습니다 (이 탐지 시각 7일 전부터, 상태 무관)');
});

test('detections screen: the check comes before create, linked detections turn the buttons off, a 티켓 column', () => {
  const page = read('../src/pages/MdrDetectionsPage.jsx');
  const check = page.indexOf('/similar-tickets`, auth)');
  assert.ok(check > 0 && page.indexOf("createStep(answer) === 'confirm'") > check);
  assert.equal((page.match(/disabled=\{busy \|\| linked\.length > 0\}/g) || []).length, 2);
  assert.ok(page.includes('{LINKED_NOTE}') && page.includes('linkedText(linked)'));
  assert.ok(page.includes('<th>티켓</th>'));
  assert.ok(page.includes('<MdrSimilarDialog check={check}') && page.includes('onAdd={addTo} onCreate={createAnyway}'));
  // Shared files untouched: the GET goes through api(), and the dialog styles live in mdr.css.
  assert.ok(!read('../src/api.js').includes('candidates'));
  assert.ok(!read('../src/style.css').includes('mdr-similar'));
  assert.ok(read('../src/styles/mdr.css').includes('.mdr-similar-list'));
});

let server, Dialog;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  Dialog = (await server.ssrLoadModule('/src/components/MdrSimilarDialog.jsx')).default;
});
after(() => server.close());

const dialog = (candidates, busy = false) => renderToStaticMarkup(createElement(Dialog, {
  check: {days: 7, candidates, detection_time: '2026-11-19T11:00:00+09:00'}, busy, onAdd: () => {}, onCreate: () => {}, onCancel: () => {}}));

test('confirm dialog: each ticket with its state, the three buttons, a closed one says reopen first', () => {
  const html = dialog([OPEN, CLOSED]);
  assert.match(html, /role="dialog"/);
  assert.ok(html.includes(OPEN.id) && html.includes(CLOSED.id));
  assert.ok(html.includes('분석 중') && html.includes('종결'));
  assert.ok(html.includes('종결 — 재개 후 추가'));
  assert.equal((html.match(/<input type="radio"[^>]*disabled=""/g) || []).length, 1);   // only the closed row is off
  const radio = id => html.match(new RegExp(`<input type="radio"[^>]*value="${id}"[^>]*/>`))[0];
  assert.ok(radio(OPEN.id).includes('checked=""') && !radio(CLOSED.id).includes('checked=""'));
  for (const label of ['기존 티켓에 추가', '그래도 새로 만들기', '취소']) assert.ok(html.includes(`>${label}</button>`), label);
  assert.doesNotMatch(html, /<button[^>]*disabled=""[^>]*>기존 티켓에 추가/);
  assert.ok(html.includes('이 탐지 시각 2026-11-19 11:00:00'));
});

test('confirm dialog: with only closed tickets, adding is off but creating anyway stays on', () => {
  const html = dialog([CLOSED]);
  assert.match(html, /<button[^>]*disabled=""[^>]*>기존 티켓에 추가/);
  assert.doesNotMatch(html, /<button[^>]*disabled=""[^>]*>그래도 새로 만들기/);
  assert.match(dialog([OPEN], true), /<button[^>]*disabled=""[^>]*>그래도 새로 만들기/);   // while sending, nothing twice
});
