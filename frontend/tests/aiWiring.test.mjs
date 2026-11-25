// AI 위험도를 기존 화면에 연결한 부분(실시간 연동 2단계 C9b~C11). 꺼짐(meta 없음)이면 기존 화면이 그대로인지 먼저 본다.
import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';

let server, EventTable, DetailModal, TicketCreateForm, ResponsePanel, TicketPanel, AttackerAiLine, ConsoleContext, ml, useMl, tickets;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  EventTable = (await server.ssrLoadModule('/src/components/EventTable.jsx')).default;
  DetailModal = (await server.ssrLoadModule('/src/components/DetailModal.jsx')).default;
  TicketCreateForm = (await server.ssrLoadModule('/src/components/TicketForm.jsx')).TicketCreateForm;
  ResponsePanel = (await server.ssrLoadModule('/src/components/ResponsePanel.jsx')).default;
  TicketPanel = (await server.ssrLoadModule('/src/components/AiPanel.jsx')).AiTicketPanel;
  AttackerAiLine = (await server.ssrLoadModule('/src/components/AiSourceSummary.jsx')).AttackerAiLine;
  ConsoleContext = (await server.ssrLoadModule('/src/lib/console.js')).ConsoleContext;
  ml = await server.ssrLoadModule('/src/lib/ml.js');
  useMl = await server.ssrLoadModule('/src/lib/useMl.js');
  tickets = await server.ssrLoadModule('/src/lib/tickets.js');
});
after(() => server.close());

const KEY = 'v1.fiveeyes_web.1795400000.' + 'a'.repeat(64);
const web = {index: 'fiveeyes_web', event_key: KEY, _time: 1795400000, layer: '웹', n_src: '10.10.10.101', n_dst: '192.168.20.10', summary: 'GET /search.php', _raw: 'raw'};
const ids = {index: 'fiveeyes_ids', event_key: 'v1.fiveeyes_ids.1795400001.' + 'b'.repeat(64), _time: 1795400001, engine: 'suricata', n_src: '10.10.10.101', summary: 'SQLi', _raw: 'raw'};
const meta = {enabled: true, mode: 'live', threshold: 38, reference_min: 30, pair_seconds: 60, settle_seconds: 30, pending_seconds: 300};
const unpaired = {label: 'suspect_unpaired', branch: 'unpaired', risk: 54, band: 'suspect', model_ok: true, model_short: 'db7c8910', scored_at: 1795400041,
  src: '10.10.10.101', request: 'GET /search.php', evidence: ['kw:union'], evidence_status: 'ok', ids: {state: 'none', count: 0, unit: 'source', checked_at: 1795400100}};
const context = {auth: 'x', search: '', tick: 0, rawSearch: '', ticketsChanged: () => {}};
const html = (component, props) => renderToStaticMarkup(createElement(ConsoleContext.Provider, {value: context}, createElement(component, props)));
const heads = markup => [...markup.matchAll(/<th[^>]*>(.*?)<\/th>/g)].map(m => m[1].replace(/<[^>]+>/g, ''));
// 11/19 main(faee48b)의 전체 표 열 — AI가 꺼져 있으면 이대로여야 한다.
const BASE_HEADS = ['시간', '소스(계층)', '인터페이스', '출발지', '목적지', '포트/서비스', '프로토콜', '동작', '엔진', '유형', '시그니처/요약', '상세'];

test('off: the event table is the table it was, and a null ai changes nothing', () => {
  const plain = html(EventTable, {rows: [web, ids], onDetail: () => {}});
  assert.deepEqual(heads(plain), BASE_HEADS);
  assert.doesNotMatch(plain, /ml-|AI 위험도/);
  assert.equal(html(EventTable, {rows: [web, ids], onDetail: () => {}, ai: null}), plain);
  const compact = html(EventTable, {rows: [web], onDetail: () => {}, compact: true});
  assert.equal(html(EventTable, {rows: [web], onDetail: () => {}, compact: true, ai: {meta, items: {[KEY]: unpaired}, state: {}}}), compact);
});

test('on: the AI column sits before 시그니처/요약 and only web rows get a score', () => {
  const markup = html(EventTable, {rows: [web, ids], onDetail: () => {}, ai: {meta, items: {[KEY]: unpaired}, state: {}, loading: false}});
  const names = heads(markup);
  assert.equal(names[names.indexOf('시그니처/요약') - 1], 'AI 위험도');
  assert.match(markup, /<td class="ml-cell" title="[^"]*"><span class="mono">54<\/span> <span class="ml-badge ml-unpaired">미탐 의심\(경보 없는 출발지\)<\/span><\/td>/);
  assert.match(markup, /<td class="ml-cell muted">—<\/td>/);  // IDS 행
});

test('E7 and off: no web rows or no live meta means no AI request at all', () => {
  assert.equal(ml.showAiColumn([ids], meta), false);
  assert.equal(ml.showAiColumn([web], null), false);
  assert.equal(ml.showAiColumn([web], {...meta, mode: 'demo'}), false);
  assert.equal(useMl.liveMeta({...meta, enabled: false}), null);
  assert.equal(useMl.liveMeta(undefined), null);
  assert.equal(useMl.liveMeta(meta), meta);
});

test('off: the detail window is unchanged without ml_risk; on: the block and the AI ticket button', () => {
  const plain = html(DetailModal, {detail: web, onClose: () => {}, onSameSource: () => {}, onSameSid: () => {}});
  assert.doesNotMatch(plain, /AI 위험도|ml-block|AI 미탐 의심/);
  const withAi = html(DetailModal, {detail: {...web, ml_risk: {item: unpaired, meta}}, onClose: () => {}, onSameSource: () => {}, onSameSid: () => {}});
  assert.match(withAi, /AI 위험도 54/);
  assert.match(withAi, /AI 미탐 의심 티켓 생성/);
  assert.ok(withAi.indexOf('ml-block') > withAi.indexOf('detail-text') && withAi.indexOf('ml-block') < withAi.indexOf('<dl>'));  // 요약 아래, 필드 위
  const stored = html(DetailModal, {detail: {...web, ml_risk: {item: unpaired, meta}}, evidence: true, onClose: () => {}, onSameSource: () => {}, onSameSid: () => {}});
  assert.doesNotMatch(stored, /AI 미탐 의심 티켓 생성/);  // 티켓에 저장된 스냅숏에서는 만들지 않는다
  assert.equal(html(DetailModal, {detail: {...web, ml_risk: {item: undefined, meta}}, onClose: () => {}, onSameSource: () => {}, onSameSid: () => {}}), plain);
});

test('E6 the AI ticket form starts as medium with the drafted title and summary; the plain form is as before', () => {
  const plain = html(TicketCreateForm, {rows: [web], onCancel: () => {}});
  assert.match(plain, /<h3>티켓 생성 /);
  assert.doesNotMatch(plain, /AI/);
  const form = html(TicketCreateForm, {rows: [web], onCancel: () => {}, ai: ml.aiTicketDefaults(unpaired, meta)});
  assert.match(form, /<h3>AI 미탐 의심 티켓 생성 /);
  assert.match(form, /value="AI 미탐 의심 · GET \/search\.php"/);
  assert.match(form, /<option value="medium" selected="">/);
  assert.match(form, /AI 위험도 54\(참고용, 심각도 아님\)/);
});

test('E5 the response form waits for a true-positive verdict on AI tickets only', () => {
  const base = tickets.ticketRules({status: 'investigating', verdict: 'pending'}, []);
  const network = {id: 'FE-1', status: 'investigating', verdict: 'pending', primary_src: '10.10.10.101'};
  assert.equal(ml.withAiRules(base, network), base);
  const ai = {...network, origin: 'ai_suspect'};
  const rules = ml.withAiRules(base, ai);
  assert.equal(rules.requestBlock, ml.AI_VERDICT_REQUIRED);
  const panel = html(ResponsePanel, {requests: [], rules, ticket: ai, run: async () => true, auth: 'x'});
  assert.match(panel, /AI 미탐 의심 티켓은 정탐 판정 뒤에 차단을 요청할 수 있습니다/);
  assert.doesNotMatch(panel, /<form\b/);
  assert.equal(ml.withAiRules(base, {...ai, verdict: 'true_positive'}), base);
  const fresh = tickets.ticketRules({status: 'new', verdict: 'pending'}, []);
  assert.equal(ml.withAiRules(fresh, {...ai, status: 'new'}).requestBlock, fresh.requestBlock);  // 분석 시작 안내가 먼저
});

test('the ticket panel reads the stored scores as the backend returns them', () => {
  const ticket = {origin: 'ai_suspect', verdict: 'true_positive', primary_src: '10.10.10.101'};
  const score = {event_key: KEY, event_time: '2026-11-25T10:00:00+09:00', method: 'GET', path: '/search.php', query: 'password=***', risk: 54,
    band: 'suspect', label: 'suspect_paired', ids_state: 'found', ids_count: 3, ids_checked_at: '2026-11-25T10:02:00+09:00', evidence: ['kw:union'],
    model_sha256: 'ab'.repeat(32)};
  const panel = html(TicketPanel, {ticket, scores: [score], meta: null});
  assert.match(panel, /<td class="mono">11\/25 10:00:00<\/td>/);
  assert.match(panel, /경보 출발지의 AI 고위험/);
  assert.match(panel, /있음 3건 \(11\/25 10:02:00\)/);
  assert.match(panel, /href="\/console\/ai-candidates\?kind=rule"/);
  assert.equal(ml.candidateKind({...ticket, verdict: 'benign'}), 'normal');
  assert.equal(ml.candidateKind({...ticket, verdict: 'pending'}), '');
  assert.equal(ml.candidateKind({verdict: 'true_positive'}), '');
});

test('off: the attackers summary line draws nothing and asks nothing', () => {
  assert.equal(html(AttackerAiLine, {ips: ['10.10.10.100'], earliest: 1795300000, latest: 1795400000}), '');
});

test('timeline names the AI record; the other names are untouched', () => {
  assert.equal(ml.AI_HISTORY_ACTIONS.attach_ai_score, 'AI 위험도 기록(참고용)');
  assert.equal(tickets.HISTORY_ACTIONS.attach_ai_score, undefined);
  assert.equal(ml.epochOf('2026-11-25T10:00:00+09:00'), Date.UTC(2026, 10, 25, 1) / 1000);
  assert.equal(ml.epochOf(1795400000), 1795400000);
  assert.equal(ml.epochOf(null), null);
});
