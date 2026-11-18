// Ticket stage lock (2026-11-18 D1·D3·D4·D6·D7): the screen says before the click what the server refuses with 409.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {START_FIRST, escalationMissing, lastMemo, sameAsLastMemo, ticketErrorText, ticketRules} from '../src/lib/tickets.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
// A ticket with everything 이관·종결 needs saved; each test takes one thing away.
const ready = (extra = {}) => ({status: 'investigating', verdict: 'true_positive', attack_success: 'attempted', recommendation: '출발지 차단', memos_this_cycle: 1, ...extra});

test('접수: 판정·공격 결과·권고·메모는 분석 시작 후, 기본 정보는 열림', () => {
  const r = ticketRules({...ready(), status: 'new', verdict: 'pending'}, []);
  assert.equal(r.analysisBlock, START_FIRST);
  assert.equal(r.memoBlock, START_FIRST);
  assert.match(START_FIRST, /분석 시작/);
  assert.equal(r.editable, true);            // 제목·심각도·담당·요약(D1)
  assert.equal(r.canStart, true);
  for (const key of ['requestBlock', 'escalateBlock', 'closeBlock']) assert.match(r[key], /분석을 시작/, key);
});

test('분석 시작 뒤에는 판정·메모가 열리고, 종결 뒤 메모는 지금처럼 남길 수 있다', () => {
  const started = ticketRules(ready(), []);
  assert.equal(started.analysisBlock, '');
  assert.equal(started.memoBlock, '');
  const closed = ticketRules(ready({status: 'closed', soc_close_kind: 'closed'}), []);
  assert.equal(closed.editable, false);
  assert.equal(closed.memoBlock, '');
  assert.equal(closed.canReopen, true);
});

test('이관: 빠진 저장 항목을 서버 순서대로 말한다', () => {
  assert.equal(ticketRules(ready(), []).escalateBlock, '');
  assert.deepEqual(escalationMissing(ready({attack_success: 'unknown', recommendation: '  ', memos_this_cycle: 0})),
                   ["공격 결과('미확인' 제외)", '권고 조치', '근거 메모 1건']);
  assert.equal(ticketRules(ready({attack_success: 'unknown'}), []).escalateBlock, "이관 전에 저장할 것: 공격 결과('미확인' 제외)");
  assert.equal(ticketRules(ready({recommendation: ''}), []).escalateBlock, '이관 전에 저장할 것: 권고 조치');
  assert.equal(ticketRules(ready({memos_this_cycle: 0}), []).escalateBlock, '이관 전에 저장할 것: 근거 메모 1건');
  // 기존 순서가 먼저: 정탐이 아니면 그 이유
  assert.match(ticketRules(ready({verdict: 'benign', memos_this_cycle: 0}), []).escalateBlock, /정탐/);
});

test('종결: 재개 뒤에는 새 메모가 있어야 하고(D4), 기존 이유가 먼저', () => {
  assert.equal(ticketRules(ready({verdict: 'benign'}), []).closeBlock, '');
  assert.equal(ticketRules(ready({verdict: 'benign', memos_this_cycle: 0}), []).closeBlock, '종결 전에 저장할 것: 근거 메모 1건');
  assert.match(ticketRules(ready({verdict: 'pending', memos_this_cycle: 0}), []).closeBlock, /판정/);
  assert.match(ticketRules(ready({memos_this_cycle: 0}), [{status: 'requested'}]).closeBlock, /1건 있습니다/);
});

test('저장하지 않은 변경이 있으면 이관·종결을 막고 무엇을 저장할지 말한다', () => {
  const r = ticketRules(ready(), [], '판정');
  assert.equal(r.escalateBlock, '저장하지 않은 변경이 있습니다(판정) — 저장 후 진행하세요');
  assert.equal(r.closeBlock, '저장하지 않은 변경이 있습니다(판정) — 저장 후 진행하세요');
  assert.equal(ticketRules(ready(), [], '기본 정보·판정').closeBlock, '저장하지 않은 변경이 있습니다(기본 정보·판정) — 저장 후 진행하세요');
  assert.equal(r.requestBlock, '');          // 대응 요청 규칙은 그대로(D3)
});

test('같은 메모: 직전 메모와만 비교하고 앞뒤 공백은 무시(D6)', () => {
  const history = [{action: 'comment', note: 'A'}, {action: 'status'}, {action: 'comment', note: '같은 메모'}, {action: 'field'}];
  assert.equal(lastMemo(history), '같은 메모');
  assert.equal(lastMemo([{action: 'create'}]), null);
  assert.equal(sameAsLastMemo(history, '  같은 메모 '), true);
  assert.equal(sameAsLastMemo(history, 'A'), false);
  assert.equal(sameAsLastMemo(history, '   '), false);
  assert.equal(sameAsLastMemo([], '아무 메모'), false);
});

test('단계 잠금 409는 할 일을 말하는 한국어로, 그 밖의 거부는 서버 문구 그대로', () => {
  assert.match(ticketErrorText({code: 'not_started', message: 'x'}), /분석 시작/);
  assert.match(ticketErrorText({code: 'duplicate_comment', message: 'x'}), /직전 메모/);
  assert.match(ticketErrorText({code: 'attack_result_required'}), /공격 결과/);
  assert.match(ticketErrorText({code: 'recommendation_required'}), /권고 조치/);
  assert.equal(ticketErrorText({code: 'memo_required', message: '근거 메모를 1건 이상 저장한 뒤 종결할 수 있습니다'}), '근거 메모를 1건 이상 저장한 뒤 종결할 수 있습니다');
  assert.equal(ticketErrorText({message: '서버 문구'}), '서버 문구');
  assert.ok(ticketErrorText(undefined));
});

test('상세 화면: 종결 띠·재개 위치·제목, 메모 저장 중 잠금, 전용 CSS(공용 style.css는 그대로)', () => {
  const page = read('../src/pages/TicketDetailPage.jsx');
  assert.ok(page.includes("import '../styles/tickets.css'"));
  assert.ok(page.includes('ClosedBanner') && page.includes('id="ticket-reopen"') && page.includes('id="ticket-reopen-reason"'));
  assert.ok(page.includes("+ ' — 재개'"));
  assert.ok(page.includes("'저장 중…'") && page.includes('setMemo(\'\')'));
  assert.ok(page.includes('ticketRules(ticket, requests, unsaved)'));
  const css = read('../src/styles/tickets.css');
  for (const cls of ['.block-reason', '.stage-lock-note', '.ticket-closed-banner']) assert.ok(css.includes(cls), cls);
  assert.ok(!read('../src/style.css').includes('ticket-closed-banner'));
});

let server, CertCard, ConsoleContext;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  CertCard = (await server.ssrLoadModule('/src/components/CertCard.jsx')).default;
  ConsoleContext = (await server.ssrLoadModule('/src/lib/console.js')).ConsoleContext;
});
after(() => server.close());

test('CERT 이관 카드: 버튼이 꺼진 이유를 바로 아래에 보인다', () => {
  const html = (ticket, escalateBlock) => renderToStaticMarkup(createElement(ConsoleContext.Provider, {value: {auth: 'x', search: ''}},
    createElement(CertCard, {ticket, escalation: null, rules: {escalateBlock}, reload: () => {}})));
  const base = {id: 'FE-1', status: 'investigating', verdict: 'true_positive', escalated_at: null};
  const blocked = html(base, '이관 전에 저장할 것: 권고 조치');
  assert.match(blocked, /<button[^>]*disabled[^>]*>CERT 이관/);
  assert.ok(blocked.includes('이관 불가: 이관 전에 저장할 것: 권고 조치'));
  const open = html(base, '');
  assert.ok(!open.includes('이관 불가'));
  assert.doesNotMatch(open, /<button[^>]*disabled[^>]*>CERT 이관/);
});

// ---- 화면 점검 뒤 수정(11/18): 저장 안 한 변경을 먼저, 같은 메모 안내 문구
test('저장 안 한 변경이 있으면 이관·종결 안내에서 그것을 먼저 말한다(분석 시작 전·종결·이관 상태보다는 뒤)', async () => {
  const {ticketRules} = await import('../src/lib/tickets.js');
  const save = '저장하지 않은 변경이 있습니다(판정) — 저장 후 진행하세요';
  // 판정을 바꾸고 저장하지 않음: 저장된 판정은 아직 '확인 중'이지만 "판정을 먼저 입력하세요"가 아니라 저장 안내
  assert.equal(ticketRules(ready({verdict: 'pending'}), [], '판정').closeBlock, save);
  assert.equal(ticketRules(ready({verdict: 'pending'}), [], '판정').escalateBlock, save);
  assert.equal(ticketRules(ready({memos_this_cycle: 0, attack_success: 'unknown'}), [], '판정').escalateBlock, save);
  assert.equal(ticketRules(ready({memos_this_cycle: 0}), [{status: 'requested'}], '판정').closeBlock, save);
  // 더 앞서는 상태
  assert.match(ticketRules({...ready(), status: 'new'}, [], '기본 정보').closeBlock, /분석을 시작/);
  assert.match(ticketRules(ready({status: 'closed'}), [], '판정').closeBlock, /이미 종결/);
  assert.match(ticketRules(ready({status: 'escalated'}), [], '판정').escalateBlock, /이미 이관/);
  // 저장 안 한 변경이 없으면 기존 이유 그대로
  assert.match(ticketRules(ready({verdict: 'pending'}), []).closeBlock, /판정을 먼저/);
});

test('같은 메모 때문에 [저장]이 막히면 메모를 고치라고, 판정 변경도 함께 막힌다는 점을 말한다', async () => {
  const {SAME_MEMO_NOTE} = await import('../src/lib/tickets.js');
  assert.match(SAME_MEMO_NOTE, /메모를 지우거나 고친 뒤 저장하세요/);
  assert.match(SAME_MEMO_NOTE, /판정/);
  assert.ok(read('../src/pages/TicketDetailPage.jsx').includes('{SAME_MEMO_NOTE}'));
});
