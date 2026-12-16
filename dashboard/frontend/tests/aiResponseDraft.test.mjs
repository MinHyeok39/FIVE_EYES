// 정탐 뒤 차단 요청 초안(2단계 P5, 11/25 승인 조건). AI 티켓·정탐·설정 켜짐일 때만 빈 칸에 채우고 "AI 초안" 표시.
// 다른 티켓과 설정이 꺼진 경우의 응답 요청 폼은 지금과 같다. 서버 렌더링이라 useEffect는 돌지 않는다(처음 값만 본다).
import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';

let server, ml, ResponsePanel, ConsoleContext, tickets;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  ml = await server.ssrLoadModule('/src/lib/ml.js');
  tickets = await server.ssrLoadModule('/src/lib/tickets.js');
  ResponsePanel = (await server.ssrLoadModule('/src/components/ResponsePanel.jsx')).default;
  ConsoleContext = (await server.ssrLoadModule('/src/lib/console.js')).ConsoleContext;
});
after(() => server.close());

const meta = {enabled: true, mode: 'live', threshold: 38};
const ai = {id: 'FE-20261125-001', origin: 'ai_suspect', status: 'investigating', verdict: 'true_positive', primary_src: '10.10.10.101'};
const network = {id: 'FE-20261125-002', status: 'investigating', verdict: 'pending', primary_src: '10.10.10.100'};
const REASON = 'AI 미탐 의심 티켓 FE-20261125-001 · 정탐 판정 뒤 차단 요청';
const panel = (ticket, extra = {}) => {
  const rules = ml.withAiRules(tickets.ticketRules(ticket, []), ticket);
  return renderToStaticMarkup(createElement(ConsoleContext.Provider, {value: {auth: 'x', search: ''}},
    createElement(ResponsePanel, {requests: [], rules, ticket, run: async () => true, auth: 'x', ...extra})));
};

test('only a true-positive AI ticket with ml on gets a draft', () => {
  assert.deepEqual(ml.aiResponseDraft(ai), {target: '10.10.10.101', reason: REASON});
  for (const t of [{...ai, verdict: 'pending'}, {...ai, verdict: 'false_positive'}, {...ai, origin: undefined}, {...ai, primary_src: null}, network, null]) {
    assert.equal(ml.aiResponseDraft(t), null);
  }
  assert.deepEqual(ml.responseDraftFor(ai, meta), ml.aiResponseDraft(ai));
  assert.equal(ml.responseDraftFor(ai, null), null);  // ml.enabled=false·DEMO·meta 실패: P5 코드가 동작하지 않는다
});

test('other tickets: the response form is exactly as before', () => {
  const before = panel(network);
  assert.equal(panel(network, {aiDraft: null}), before);
  assert.equal(panel(network, {aiDraft: ml.responseDraftFor(network, meta)}), before);
  assert.match(before, /<input class="mono" required="" maxLength="45" placeholder="10\.10\.10\.100" value=""\/>/);
  assert.match(before, /<textarea rows="2" required="" maxLength="2000"><\/textarea>/);
  assert.doesNotMatch(before, /AI 초안/);
});

test('ml off: a true-positive AI ticket gets the plain empty form', () => {
  const off = panel(ai, {aiDraft: ml.responseDraftFor(ai, null)});
  assert.match(off, /value=""/);
  assert.doesNotMatch(off, /AI 초안|정탐 판정 뒤 차단 요청/);
  assert.equal(off, panel(ai));
});

test('on: the draft fills the empty fields, is marked, stays editable and is not sent', () => {
  let sent = 0;
  const original = globalThis.fetch;
  globalThis.fetch = async () => { sent += 1; throw new Error('no network in tests'); };
  try {
    const on = panel(ai, {aiDraft: ml.responseDraftFor(ai, meta)});
    assert.match(on, /<input class="mono" required="" maxLength="45" placeholder="10\.10\.10\.101" value="10\.10\.10\.101"\/>/);
    assert.ok(on.includes(`>${REASON}</textarea>`));
    assert.equal((on.match(/AI 초안 — 확인 후 제출/g) || []).length, 2);
    assert.doesNotMatch(on, /readOnly|readonly|disabled/);  // 담당자가 고치거나 지울 수 있다
    assert.match(on, /<button class="primary">차단 요청 기록<\/button>/);  // 제출은 담당자가 누를 때만
  } finally {
    globalThis.fetch = original;
  }
  assert.equal(sent, 0);
});

test('E5 still comes first: before a true-positive verdict there is no form and no draft', () => {
  const pending = {...ai, verdict: 'pending'};
  const markup = panel(pending, {aiDraft: ml.responseDraftFor(pending, meta)});
  assert.match(markup, new RegExp(ml.AI_VERDICT_REQUIRED));
  assert.doesNotMatch(markup, /<form\b|AI 초안/);
});
