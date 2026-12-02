// AI 위험도 컴포넌트 렌더링(실시간 연동 2단계). 시험 기준 ~/fe-notes/ml2_시험기준_20261125.json X1·X2·X5·X8, F5·E5.
import assert from 'node:assert/strict';
import {readFileSync, readdirSync, statSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';

let server, Cell, Head, Detail, TicketPanel, Summary, SourceView, Candidates;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  const cell = await server.ssrLoadModule('/src/components/AiRiskCell.jsx');
  const panel = await server.ssrLoadModule('/src/components/AiPanel.jsx');
  Cell = cell.default; Head = cell.AiColumnHead; Detail = panel.AiDetailBlock; TicketPanel = panel.AiTicketPanel;
  Summary = (await server.ssrLoadModule('/src/components/AiSourceSummary.jsx')).default;
  SourceView = (await server.ssrLoadModule('/src/components/AiSourceDialog.jsx')).AiSourceView;
  Candidates = (await server.ssrLoadModule('/src/pages/AiCandidatesPage.jsx')).CandidateTable;
});
after(() => server.close());

const HOSTILE = ['<script>alert(1)</script>', '"><img src=x onerror=alert(1)>', '<svg/onload=alert(1)>'];
const KEY = 'v1.fiveeyes_web.1795400000.' + 'a'.repeat(64);
const row = {index: 'fiveeyes_web', event_key: KEY};
const unpaired = {label: 'suspect_unpaired', branch: 'unpaired', risk: 54, band: 'suspect', model_ok: true, model_short: 'db7c8910',
  scored_at: 1795400041, src: '10.10.10.101', request: 'GET /search.php', evidence: HOSTILE, evidence_status: 'ok',
  ids: {state: 'none', count: 0, unit: 'source', checked_at: 1795400100}};
const html = (component, props) => renderToStaticMarkup(createElement(component, props));
const wrapRow = (component, props) => html('table', {children: createElement('tbody', null, createElement('tr', null, createElement(component, props)))});
const tags = markup => (markup.match(/<(script|img|svg|iframe|a)\b/gi) || []);

test('X1 hostile evidence renders as text only in the cell, detail block and ticket panel', () => {
  const block = html(Detail, {item: unpaired, meta: null, onCreate: () => {}, onSameSource: () => {}});
  assert.deepEqual(tags(block), []);
  assert.match(block, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.match(block, /&quot;&gt;&lt;img src=x onerror=alert\(1\)&gt;/);
  const panel = html(TicketPanel, {ticket: {origin: 'ai_suspect', verdict: 'pending', primary_src: '10.10.10.101'}, meta: null,
    scores: [{event_key: KEY, event_time: '2026-11-25T10:00:00+09:00', method: 'GET', path: HOSTILE[1], query: 'a=<b>', risk: 54, label: 'suspect_unpaired',
      band: 'suspect', ids_state: 'none', ids_count: 0, evidence: HOSTILE, model_sha256: 'd'.repeat(64)}], onSameSource: () => {}});
  assert.deepEqual(tags(panel), []);
  assert.match(panel, /&lt;svg\/onload=alert\(1\)&gt;/);
  const cell = wrapRow(Cell, {row, items: {[KEY]: unpaired}, meta: null});
  assert.deepEqual(tags(cell), []);
});

test('X2 links and scripts in AI text never become anchors', () => {
  const item = {...unpaired, evidence: ['javascript:alert(1)', 'https://evil.example'], request: 'GET https://evil.example/x'};
  for (const markup of [html(Detail, {item, meta: null, onCreate: () => {}}), wrapRow(Cell, {row, items: {[KEY]: item}, meta: null}),
    html(SourceView, {data: {counts: {suspect: 1}, recent: [{event_key: 'k', event_time: 1, request: 'GET javascript:alert(1)', risk: 70, evidence: ['https://evil.example']}]}, meta: null, range: '24h'})]) {
    assert.equal((markup.match(/<a\b/g) || []).length, 0);
    assert.doesNotMatch(markup, /href=/);
  }
  const table = html(Candidates, {rows: [{ticket_id: 'FE-20261125-001', event_key: KEY, status: 'investigating', event_time_epoch: 1795400000,
    src: '10.10.10.101', method: 'GET', path: 'javascript:alert(1)', query: 'password=***', evidence: ['https://evil.example'], ids_state: 'none'}]});
  const hrefs = [...table.matchAll(/href="([^"]*)"/g)].map(m => m[1]);
  assert.deepEqual(hrefs, ['/console/tickets/FE-20261125-001']);  // 앱 안 티켓 링크 하나뿐
});

test('F5 the AI ticket button is only on ① with the configured model', () => {
  const has = item => /AI 미탐 의심 티켓 생성/.test(html(Detail, {item, meta: null, onCreate: () => {}}));
  assert.equal(has(unpaired), true);
  assert.equal(has({...unpaired, label: 'suspect_paired', branch: 'paired', ids: {state: 'found', count: 2}}), false);
  assert.equal(has({...unpaired, label: 'suspect_unknown', ids: {state: 'unknown'}}), false);
  assert.equal(has({...unpaired, model_ok: false, label: 'model_mismatch'}), false);
});

test('the two branches and the footnote in the detail block', () => {
  const one = html(Detail, {item: unpaired, meta: null});
  assert.match(one, /AI 위험도 54 · <span class="ml-badge ml-unpaired">미탐 의심\(경보 없는 출발지\)<\/span>/);
  assert.match(one, /같은 출발지 ±60초 Suricata 경보: 0건/);
  assert.match(one, /이 요청을 IPS가 잡았다는 뜻이 아닙니다/);
  const two = html(Detail, {item: {...unpaired, label: 'suspect_paired', branch: 'paired', ids: {state: 'found', count: 3}}, meta: null});
  assert.match(two, /경보 출발지의 AI 고위험/);
  assert.match(two, /경보: 3건/);
});

test('E7 cell: non-web rows show a dash; unknown key while loading shows …', () => {
  assert.match(wrapRow(Cell, {row: {index: 'fiveeyes_ids', event_key: 'x'}, items: {}, meta: null}), /<td class="ml-cell muted">—<\/td>/);
  assert.match(wrapRow(Cell, {row, items: {}, meta: null, loading: true}), /…/);
  assert.match(wrapRow(Cell, {row, items: {[KEY]: {label: 'low', risk: 12}}, meta: null}), /<span class="mono muted">12<\/span>/);
  const head = html('table', {children: createElement('thead', null, createElement('tr', null, createElement(Head, {meta: null, state: {error: 'x'}, items: {}})))});
  assert.match(head, /AI 위험도<span class="ml-head-note"> AI 조회 실패<\/span>/);
});

test('E4·E5 ticket panel: only AI tickets, verdict notice', () => {
  assert.equal(html(TicketPanel, {ticket: {origin: null}, scores: []}), '');
  const done = html(TicketPanel, {ticket: {origin: 'ai_suspect', verdict: 'true_positive'}, scores: []});
  assert.match(done, /룰 후보 목록에 올라갑니다/);
});

test('② summary line: zero is text, a count opens the record; nothing when off', () => {
  const markup = html(Summary, {data: {mode: 'live', counts: {'10.10.10.101': 4, '10.10.10.100': 0}}, meta: null, onOpen: () => {}});
  assert.match(markup, /10\.10\.10\.101<\/span> · <button class="link-button">이 출발지의 AI 38점 이상 요청 4건\(요청 단위 대조 아님\)<\/button>/);
  assert.match(markup, /<span class="muted">이 출발지의 AI 38점 이상 요청 0건/);
  assert.equal(html(Summary, {data: {mode: 'demo', counts: {}}, meta: null}), '');
  assert.equal(html(Summary, {data: null, meta: null}), '');
  const ticket = html(Summary, {data: {mode: 'live', counts: {'10.10.10.100': 1}}, meta: null, onOpen: () => {}, scope: 'ticket'});
  assert.match(ticket, /요청 1건\(IPS 근거 시각 ±60초, 요청 단위 대조 아님\)<\/button>/);
  const range = html(Summary, {data: {mode: 'live', counts: {'10.10.10.100': 70}}, meta: null, onOpen: () => {}, scope: 'range'});
  assert.match(range, /요청 70건\(선택 기간, 요청 단위 대조 아님\)<\/button>/);
});

test('X8 candidate rows show only the masked query', () => {
  const table = html(Candidates, {rows: [{ticket_id: 'FE-20261125-001', event_key: KEY, status: 'closed', src: '10.10.10.101', method: 'POST',
    path: '/login.php', query: 'id=a&password=***', evidence: [], ids_state: 'found', ids_count: 2}]});
  assert.match(table, /password=\*\*\*/);
  assert.match(table, /있음 2건/);
});

test('X5 no raw HTML injection anywhere in the frontend source', () => {
  const files = [];
  const walk = dir => readdirSync(dir).forEach(name => {
    const path = `${dir}/${name}`;
    statSync(path).isDirectory() ? walk(path) : /\.(jsx?|mjs)$/.test(name) && files.push(path);
  });
  walk(new URL('../src', import.meta.url).pathname);
  assert.ok(files.length > 20);
  for (const path of files) {
    assert.doesNotMatch(readFileSync(path, 'utf8'), /dangerouslySetInnerHTML|\.innerHTML\s*=|outerHTML\s*=|insertAdjacentHTML/, path);
  }
});

test('11/26 8011 점검: AI 티켓 패널·AI 후보 표의 IDS 열 머리는 "IPS 경보"(± 기호 없음), 뜻은 툴팁', () => {
  const panel = html(TicketPanel, {ticket: {origin: 'ai_suspect', verdict: 'pending'}, scores: [], meta: null});
  const table = html(Candidates, {rows: [{ticket_id: 'FE-20261125-001', event_key: 'k', status: 'investigating', ids_state: 'none'}]});
  for (const markup of [panel, table]) {
    assert.match(markup, /<th title="같은 출발지 ±60초 Suricata 경보 유무\(티켓에 넣을 때 확인\)\. 출발지 단위 추정이며 요청 단위 대조가 아닙니다\.">IPS 경보<\/th>/);
    assert.doesNotMatch(markup, /IDS ±초/);
  }
});
