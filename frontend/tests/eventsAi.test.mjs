// 이벤트 탐색의 AI 위험도 조건과 Dashboard AI 위험 판정 칸(12/5 이름)이 여는 주소(2026-12-04, 팀장 지시 권고 A).
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {AI_EVENTS_KEYS, aiCell, aiEventsHref} from '../src/lib/kpiCells.js';
import {AI_SUSPECT, aiSuspectLabel, aiSuspectTip} from '../src/lib/ml.js';
import {parseFilters} from '../src/lib/filters.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
let server, EventsPage, listParams, ConsoleContext;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  ({default: EventsPage, listParams} = await server.ssrLoadModule('/src/pages/EventsPage.jsx'));
  ({ConsoleContext} = await server.ssrLoadModule('/src/lib/console.js'));
});
after(() => server.close());

const html = element => renderToStaticMarkup(element).replace(/^(<link rel="preload"[^>]*\/>)+/, '');
const params = (extra = {}) => ({source: 'all', q: '', offset: 0, ai: '', alert_from: '', alert_to: '', alert_src: '', ...extra});
const page = eventParams => html(createElement(ConsoleContext.Provider, {value: {
  auth: 'x', tick: 0, query: 'range=24h', report: () => {}, filters: parseFilters(''), rawSearch: '', eventParams, changeEventParams: () => {},
}}, createElement(EventsPage, {onDetail: () => {}})));

test('the AI cell opens the event list with the AI condition, the period and the attacker only', () => {
  assert.equal(AI_SUSPECT, 'suspect');
  assert.deepEqual(AI_EVENTS_KEYS, ['range', 'earliest', 'latest', 'attacker']);
  assert.equal(aiEventsHref('?range=7d&attacker=a1'), '/console/events?range=7d&attacker=a1&source=fiveeyes_web&ai=suspect');
  assert.equal(aiEventsHref(''), '/console/events?source=fiveeyes_web&ai=suspect', 'default period: nothing to carry');
  // 칸 숫자가 쓰지 않는 필터(인터페이스·출발지·포트·시스템 트래픽 등)는 싣지 않는다. 직접 지정한 기간은 그대로 간다.
  assert.equal(aiEventsHref('?earliest=2026-12-03T09:00&latest=2026-12-04T09:00&iface=wan&src=x&dport=80&exclude_system=0&type=XSS&attacker=other'),
    '/console/events?earliest=2026-12-03T09%3A00&latest=2026-12-04T09%3A00&attacker=other&source=fiveeyes_web&ai=suspect');
  const ok = aiCell({data: {mode: 'live', value: 5, sources: 1, threshold: 38}, error: '', loading: false}, '?range=1h');
  assert.equal(ok.href, '/console/events?range=1h&source=fiveeyes_web&ai=suspect');
  assert.equal(aiCell({data: null, error: 'ml_disabled', loading: false}, '?range=1h').href, null, 'nothing to open when AI is off or unreachable');
});

test('the condition\'s words follow the configured threshold', () => {
  assert.equal(aiSuspectLabel(null), 'AI 위험도 38점 이상');
  assert.equal(aiSuspectLabel({threshold: 40}), 'AI 위험도 40점 이상');
  assert.equal(aiSuspectTip({threshold: 38}).split('\n')[0], '서버에 도달한 웹 요청 중 AI 위험도 38점 이상만 · 선택 기간·공격자 필터 기준');
  assert.match(aiSuspectTip(null), /Dashboard AI 위험 판정 칸과 같은 기준/);
});

test('the list request: the condition asks for web requests only; without it nothing changes', () => {
  assert.equal(listParams(params()).toString(), 'view=parsed&limit=50&source=all&q=&offset=0');
  assert.equal(listParams(params({source: 'fiveeyes_fw', offset: 50})).toString(), 'view=parsed&limit=50&source=fiveeyes_fw&q=&offset=50');
  assert.equal(listParams(params({ai: AI_SUSPECT, q: 'union', offset: 100})).toString(), 'view=parsed&limit=50&source=fiveeyes_web&q=union&offset=100&ai=suspect',
    'same page size and paging as the plain list');
  assert.equal(listParams(params({ai: AI_SUSPECT, source: 'all'})).get('source'), 'fiveeyes_web');
});

test('with the condition on: a checked box, the source fixed to Apache 웹, and a line that says what is shown with 해제', () => {
  const on = page(params({ai: AI_SUSPECT, source: 'fiveeyes_web'}));
  assert.match(on, /<select aria-label="로그 소스" disabled="" title="AI 위험도 조건은 Apache 웹 요청만 봅니다">/);
  assert.match(on, /<option value="fiveeyes_web" selected="">Apache 웹<\/option>/);
  assert.match(on, /<label class="check-field ai-scope-field" title="[^"]*"><input type="checkbox" checked=""\/>AI 위험도 38점 이상<\/label>/);
  assert.match(on, /<p class="alert-scope ai-scope" role="status"><b>AI 위험도 38점 이상<\/b> <span>서버에 도달한 웹 요청<\/span><span class="muted"> · 위 필터의 기간·공격자 기준 · Dashboard AI 위험 판정 칸과 같은 기준<\/span><button type="button" class="link-button">해제<\/button><\/p>/);
  const off = page(params());
  assert.ok(!off.includes('ai-scope'), 'no line and, before the AI settings answer, no box');
  assert.match(off, /<select aria-label="로그 소스">/);
});

test('the layout reads ?ai=suspect only and keeps it when the filters change; rows are still chosen for tickets', () => {
  const layout = read('../src/components/ConsoleLayout.jsx');
  assert.match(layout, /ai: p\.get\('ai'\) === AI_SUSPECT \? AI_SUSPECT : ''/);
  assert.match(layout, /onEvents \? \{source: eventParams\.source, q: eventParams\.q, ai: eventParams\.ai,/);
  const events = read('../src/pages/EventsPage.jsx');
  assert.match(events, /<EventTable rows=\{d\.rows\} onDetail=\{ai \? detailWithAi : onDetail\} selection=\{selection\} ai=\{ai\} \/>/);
  assert.match(events, /<button className="primary" onClick=\{\(\) => setForm\('create'\)\}>티켓 생성<\/button>/);
  assert.match(read('../src/style.css'), /^\.searchbar \.ai-scope-field input \{ flex: none; width: 15px; min-width: 0; \}$/m);
});
