// Renders the card to HTML with what the project already has: vite to read JSX, react-dom to render.
import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';

let server, CertCard, ResponsePanel, ConsoleContext;

before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  CertCard = (await server.ssrLoadModule('/src/components/CertCard.jsx')).default;
  ResponsePanel = (await server.ssrLoadModule('/src/components/ResponsePanel.jsx')).default;
  ConsoleContext = (await server.ssrLoadModule('/src/lib/console.js')).ConsoleContext;
});
after(() => server.close());

const at = '2026-11-06T14:43:50+09:00';
const base = {id: 'FE-1', status: 'escalated', verdict: 'true_positive', escalated_at: at, escalation_reason: '판단 요청', cert_ack_at: null, cert_ack_by: null, cert_reply_at: null};
const state = (stage, overdue = false) => ({stage, elapsed_seconds: 720, overdue, wait_minutes: 30});

function html(ticket, escalation, escalateBlock = '') {
  const card = createElement(CertCard, {ticket, escalation, rules: {escalateBlock}, reload: () => {}});
  return renderToStaticMarkup(createElement(ConsoleContext.Provider, {value: {auth: 'x', search: ''}}, card));
}

test('after escalating there is nothing to type on the ticket', () => {
  const page = html(base, state('ack_wait'));
  assert.doesNotMatch(page, /<(input|textarea|select)\b/);
  assert.doesNotMatch(page, /<form\b/);
  for (const gone of ['접수자', 'CERT 접수 확인', '회신 기록']) assert.ok(!page.includes(gone), gone);
  assert.ok(page.includes('접수 대기 · 12분'));
  assert.ok(page.includes('이관 사유') && page.includes('판단 요청'));
  assert.ok(page.includes('이관 보고서'));
  assert.ok(page.includes('href="/console/escalations?ticket=FE-1&amp;record=1"'));
});

test('the badge turns to the warning color past the limit', () => {
  assert.ok(html(base, state('ack_wait', true)).includes('color:var(--danger)'));
  assert.ok(!html(base, state('ack_wait')).includes('color:var(--danger)'));
});

test('the progress line shows the recorded time under its own name', () => {
  const page = html({...base, cert_ack_at: '2026-11-06T14:50:00+09:00', cert_ack_by: '홍길동', cert_reply_at: '2026-11-06T15:10:00+09:00'}, state('replied'));
  assert.ok(page.includes('14:43') && page.includes('14:50') && page.includes('홍길동') && page.includes('회신 기록 시각') && page.includes('15:10'));
});

test('a closed escalation has no link to record a response', () => {
  const page = html({...base, status: 'closed'}, state('closed'));
  assert.ok(page.includes('종결'));
  assert.ok(!page.includes('응답 기록'));
});

test('before escalating the card is one line with the button, off until the verdict', () => {
  const pending = html({...base, status: 'investigating', verdict: 'pending', escalated_at: null, escalation_reason: null}, null, '정탐으로 판정해야 이관할 수 있습니다');
  assert.ok(pending.includes('정탐 판정 후 이관할 수 있습니다'));
  assert.match(pending, /<button[^>]*disabled[^>]*>CERT 이관/);
  assert.doesNotMatch(pending, /<(input|textarea)\b/);
  const ready = html({...base, status: 'investigating', escalated_at: null, escalation_reason: null}, null);
  assert.ok(ready.includes('이관 사유를 적고 CERT로 넘깁니다'));
  assert.doesNotMatch(ready, /<button[^>]*disabled[^>]*>CERT 이관/);
});

test('a reopened ticket keeps the button and points to the earlier escalation', () => {
  const page = html({...base, status: 'investigating'}, null);
  assert.ok(page.includes('이전 이관 기록은 타임라인을 참고하세요'));
  assert.doesNotMatch(page, /<button[^>]*disabled[^>]*>CERT 이관/);
});

const panel = (requests, requestBlock = '') => renderToStaticMarkup(createElement(ResponsePanel, {requests, rules: {requestBlock}, ticket: {id: 'FE-1', primary_src: '10.10.10.100'}, run: async () => {}, auth: 'x'}));
const request = (id, status, extra = {}) => ({id, target: '10.10.10.100', status, reason: '사유', requested_at: at, handled_at: null, handled_by: null, note: null, ...extra});

test('with no request the form is open', () => {
  const page = panel([]);
  assert.ok(page.includes('차단 요청 IP') && page.includes('차단 요청 기록'));
  assert.ok(!page.includes('차단 요청 추가'));
});

test('with a request the form waits behind the button', () => {
  const page = panel([request(1, 'requested')]);
  assert.ok(page.includes('+ 차단 요청 추가'));
  assert.ok(!page.includes('차단 요청 IP'));
});

test('a waiting request keeps its note and buttons', () => {
  const page = panel([request(1, 'requested')]);
  assert.ok(page.includes('처리 메모') && page.includes('>완료<') && page.includes('>거절<'));
  assert.doesNotMatch(page, /<details/);
});

test('a finished request is folded to one line', () => {
  const page = panel([request(1, 'rejected', {handled_at: '2026-11-06T14:52:10+09:00', handled_by: 'analyst', note: '내부 판단'})]);
  assert.match(page, /<details><summary>10\.10\.10\.100 · 거절 · 14:52 · 내부 판단<\/summary>/);
  assert.doesNotMatch(page, /<details open/);
  assert.ok(!page.includes('>완료<'));
});

test('a blocked ticket shows why instead of the button', () => {
  const page = panel([request(1, 'done', {handled_at: at})], '종결된 티켓입니다');
  assert.ok(page.includes('종결된 티켓입니다'));
  assert.ok(!page.includes('차단 요청 추가'));
});

test('a ticket closed without escalating says so', () => {
  const page = html({...base, status: 'closed', escalated_at: null, escalation_reason: null}, null);
  assert.ok(page.includes('이관 없이 종결'));
  assert.ok(!page.includes('>CERT 이관</button>'));
});
