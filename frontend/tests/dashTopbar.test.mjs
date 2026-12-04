// Dashboard 상단 바·SIEM 연결 상태(2026-12-04). 수치 네 칸의 시험은 뒤 커밋에서 이 파일에 더한다.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {DETAIL_KEYS, MENU_RESET, detailCount, filterParams, parseFilters} from '../src/lib/filters.js';
import {SIEM_LINE, SIEM_LOST, connectionStatus, healthStatus, siemTip} from '../src/lib/status.js';
import {dismissHandlers} from '../src/lib/useDismiss.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
let server, FilterBar, RefreshGroup, TopBar, Sidebar, ConsoleLayout, Overview, AiCandidatesPage, ConsoleContext;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  ({default: FilterBar, RefreshGroup} = await server.ssrLoadModule('/src/components/FilterBar.jsx'));
  TopBar = (await server.ssrLoadModule('/src/components/TopBar.jsx')).default;
  Sidebar = (await server.ssrLoadModule('/src/components/Sidebar.jsx')).default;
  ConsoleLayout = (await server.ssrLoadModule('/src/components/ConsoleLayout.jsx')).default;
  Overview = await server.ssrLoadModule('/src/pages/OverviewPage.jsx');
  AiCandidatesPage = (await server.ssrLoadModule('/src/pages/AiCandidatesPage.jsx')).default;
  ({ConsoleContext} = await server.ssrLoadModule('/src/lib/console.js'));
});
after(() => server.close());

const html = element => renderToStaticMarkup(element).replace(/^(<link rel="preload"[^>]*\/>)+/, '');
const OPTIONS = {attackers: [{id: 'a1', name: 'A1'}], other_attacker: 'other', interfaces: [], engines: [], actions: [], types: []};
// 12/4 10:57:43 KST
const LAST = Date.UTC(2026, 11, 4, 1, 57, 43) / 1000;
const bar = (search = '', extra = {}) => html(createElement(FilterBar, {filters: parseFilters(search), options: OPTIONS, onChange: () => {}, loading: false,
  onRefresh: () => {}, lastSearch: LAST, auto: true, onAuto: () => {}, ...extra}));

// ── 1. 상단 바 ─────────────────────────────────────────────────────────────────────────────────────────────────────
test('1: the period is four joined buttons in one border; the chosen one is pressed; 기간 지정 carries its range in the tooltip', () => {
  const plain = bar();
  const seg = /<div class="seg range-seg" role="group" aria-label="기간">(.*?)<\/div>/.exec(plain)[1];
  assert.deepEqual([...seg.matchAll(/<button[^>]*>([^<]*)<\/button>/g)].map(m => m[1]), ['1시간', '24시간', '7일', '기간 지정 ▾']);
  assert.deepEqual([...seg.matchAll(/aria-pressed="(\w+)"/g)].map(m => m[1]), ['false', 'true', 'false', 'false']);
  const custom = bar('?earliest=2026-12-03T10:00&latest=2026-12-03T22:00');
  assert.match(custom, /aria-pressed="true" aria-expanded="false" aria-haspopup="dialog" title="기간 2026-12-03 10:00 ~ 2026-12-03 22:00">기간 지정 ▾/);
  assert.ok(!plain.includes('class="chips"') && !plain.includes('class="pop '), 'no chip row; nothing open until pressed');
  const css = read('../src/style.css');
  assert.match(css, /^\.seg \{ display: inline-flex; align-items: stretch; flex: none; border: 1px solid var\(--sep\); border-radius: var\(--radius\); overflow: hidden; \}$/m);
  assert.match(css, /^\.seg > button\[aria-pressed=true\] \{ background: var\(--btn-bg\); box-shadow: inset 0 0 0 1px var\(--accent\); \}$/m);
});

test('1: one 필터 ▾ holds 시스템 트래픽 제외 first, then the detail filters; it shows how many detail filters are on', () => {
  assert.match(bar(), /<button type="button" class="filter-button" aria-expanded="false" aria-haspopup="dialog" title="시스템 트래픽 제외·상세 필터">필터 ▾<\/button>/);
  assert.match(bar('?src=192.0.2.9&engine=suricata'), /title="상세 필터 2개 적용">필터<span class="filter-count mono" aria-label="적용 2개">2<\/span> ▾<\/button>/);
  assert.match(bar('?attacker=a1'), />필터 ▾<\/button>/, 'the attacker has its own select and is not counted');
  assert.deepEqual(DETAIL_KEYS, ['iface', 'src', 'dport', 'engine', 'action', 'type']);
  assert.equal(detailCount(parseFilters('?iface=wan&dport=80&exclude_system=0')), 2);
  assert.deepEqual(MENU_RESET, {excludeSystem: true, iface: '', src: '', dport: '', engine: '', action: '', type: ''});
  const source = read('../src/components/FilterBar.jsx');
  const menu = source.slice(source.indexOf('<div className="pop filter-menu"'), source.indexOf('{!filters.excludeSystem && ('));
  const order = ['시스템 트래픽 제외', '인터페이스', '출발지 IP', '목적지 포트', '"엔진"', '"동작"', '공격 유형', '필터 초기화'].map(t => menu.indexOf(t));
  assert.ok(order.every((n, i) => n > 0 && (i === 0 || n > order[i - 1])), String(order));
  assert.match(menu, /onClick=\{\(\) => onChange\(MENU_RESET\)\}>필터 초기화<\/button>/);
});

test('1: with system traffic counted, an orange 시스템 트래픽 포함 sits beside 필터; the values still go in the address as before', () => {
  assert.ok(!bar().includes('시스템 트래픽 포함'));
  assert.match(bar('?exclude_system=0'), /<button type="button" class="warn-chip" title="시스템 트래픽\(잡음\)도 셉니다 · 누르면 다시 뺍니다">시스템 트래픽 포함<\/button>/);
  assert.match(read('../src/style.css'), /^\.warn-chip \{[^}]*border-color: var\(--warn\); color: var\(--warn\);/m);
  const f = parseFilters('?range=7d&exclude_system=0&src=192.0.2.9&attacker=a1');
  assert.equal(filterParams(f).toString(), 'range=7d&exclude_system=0&attacker=a1&src=192.0.2.9');
});

test('1: refresh, the last search time and the 60 s switch are one bordered group; the date is the time\'s tooltip', () => {
  const group = /<div class="seg refresh-seg" role="group" aria-label="갱신">(.*?)<\/div>/.exec(bar())[1];
  assert.match(group, /^<button type="button" class="seg-icon" aria-label="새로고침" title="새로고침"><svg/);
  assert.match(group, /<button type="button" class="mono last-search" title="마지막 검색 2026-12-04 10:57:43 · 누르면 새로고침">10:57:43<\/button>/);
  assert.match(group, /<button type="button" class="auto-toggle" aria-pressed="true" title="60초마다 자동 갱신 · 누르면 끔"><i class="auto-dot on" aria-hidden="true"><\/i>자동 60초<\/button>$/);
  const off = /<div class="seg refresh-seg"[^>]*>(.*?)<\/div>/.exec(bar('', {auto: false, lastSearch: null}))[1];
  assert.match(off, /title="검색 중">검색 중<\/button>/);
  assert.match(off, /aria-pressed="false" title="자동 갱신 꺼짐 · 누르면 60초마다 갱신"><i class="auto-dot" aria-hidden="true"><\/i>자동 꺼짐<\/button>/);
  assert.match(read('../src/style.css'), /^\.auto-dot\.on \{ background: var\(--ok\); \}$/m);
  assert.ok(!bar().includes('마지막 검색 10'), 'the words 마지막 검색 are in the tooltip only');
});

test('1: menus close on a press outside or on Esc; a field still focused inside is let go first so its value is kept', () => {
  const inside = {blurred: 0, blur() { this.blurred += 1; }};
  const box = {current: {contains: node => node === inside || node === 'button'}};
  let closed = 0;
  const close = () => { closed += 1; };
  let focused = inside;
  const {outside, escape} = dismissHandlers(box, close, () => focused);
  outside({target: 'button'});
  escape({key: 'Enter'});
  assert.equal(closed, 0, 'a press inside, or another key, leaves it open');
  outside({target: 'page'});
  assert.deepEqual([closed, inside.blurred], [1, 1]);
  focused = null;
  escape({key: 'Escape'});
  assert.deepEqual([closed, inside.blurred], [2, 1]);
  const filterBar = read('../src/components/FilterBar.jsx'), topBar = read('../src/components/TopBar.jsx');
  assert.match(filterBar, /useDismiss\(open, close, box\);/);
  assert.equal(filterBar.match(/= usePopover\(\)/g).length, 2, 'the period form and the filter menu');
  assert.match(topBar, /useDismiss\(open, close, box\);/);
});

const topBar = siem => html(createElement(ConsoleContext.Provider, {value: {auth: 'x', search: ''}},
  createElement(TopBar, {pathname: '/console', query: '', siem, username: 'analyst', onLogout: () => {}})));

test('1: logging out is in the account menu (AN analyst ▾); the bar has no SIEM badge', () => {
  const fine = topBar({status: 'live', checkedAt: Date.UTC(2026, 11, 4, 1, 57, 43)});
  assert.ok(!fine.includes('class="status') && !fine.includes('로그아웃'));
  assert.match(fine, /<button type="button" class="user" aria-expanded="false" aria-haspopup="menu" title="계정"><span class="avatar">AN<\/span>analyst ▾<\/button>/);
  assert.match(read('../src/components/TopBar.jsx'), /onClick=\{\(\) => \{ setOpen\(false\); onLogout\(\); \}\}><LogOut [^>]*\/>로그아웃<\/button>/);
  assert.match(read('../src/styles/shell.css'), /^\.account-menu \{ left: auto; right: 0; min-width: 150px; padding: 6px; \}$/m);
});

test('1: the other screens that share the filter row get the same row: 공격자, 탐지, 방화벽, 웹, 이벤트 탐색', () => {
  const layout = pathname => html(createElement(ConsoleLayout, {auth: 'x', username: 'analyst', pathname, search: '', onLogout: () => {}}));
  for (const path of ['/console/attackers', '/console/detections', '/console/firewall', '/console/web', '/console/events']) {
    const page = layout(path);
    assert.ok(page.includes('class="seg range-seg"') && page.includes('class="filter-button"') && page.includes('class="seg refresh-seg"'), path);
  }
  for (const path of ['/console/mdr', '/console/tickets', '/console/escalations', '/console/ai-candidates']) assert.ok(!layout(path).includes('class="filters"'), path);
});

// ── 2. SIEM 연결 상태 ──────────────────────────────────────────────────────────────────────────────────────────────
test('2: the bar shows SIEM only when the connection is lost: a red chip among the tools, with the state and time in its tooltip', () => {
  assert.ok(!topBar({status: 'live', checkedAt: Date.UTC(2026, 11, 4, 1, 57, 43)}).includes('siem-lost'));
  for (const status of ['demo', 'input', 'too_many', 'connecting']) assert.ok(!topBar({status, checkedAt: null}).includes('siem-lost'), status);
  const lost = topBar({status: 'error', checkedAt: Date.UTC(2026, 11, 4, 1, 57, 43)});
  assert.match(lost, /World view<\/a><span class="siem-lost" role="alert" title="SIEM 연결 끊김 · 마지막 확인 10:57:43"><i aria-hidden="true"><\/i>SIEM 연결 끊김<\/span><div class="alert-bell">/);
});

test('2: the SIEM line\'s words by state, decided by the badge\'s own rule; ticket screens ask /api/health', () => {
  assert.deepEqual(SIEM_LINE.live, ['SIEM 연결됨', 'live']);
  assert.deepEqual(SIEM_LINE.error, ['SIEM 연결 끊김', 'failed']);
  assert.equal(SIEM_LOST, 'SIEM 연결 끊김');
  for (const state of ['live', 'demo', 'error', 'input', 'too_many', 'connecting']) assert.ok(SIEM_LINE[state], state);
  assert.equal(connectionStatus([{data: {mode: 'LIVE'}}], 'live'), 'live');
  assert.equal(healthStatus({data: {mode: 'live', authenticated_search: true}}), 'live');
  assert.equal(healthStatus({data: {mode: 'live', authenticated_search: false}}), 'error');
  assert.equal(healthStatus({data: {mode: 'demo', authenticated_search: false}}), 'demo');
  assert.equal(healthStatus({error: 'Splunk TLS/network', errorStatus: 502}), 'error');
  assert.equal(healthStatus({data: null, loading: true}), 'connecting');
  assert.equal(siemTip('live', Date.UTC(2026, 11, 4, 1, 57, 43)), 'SIEM 연결됨 · 마지막 확인 10:57:43');
  assert.equal(siemTip('connecting', null), 'SIEM 확인 중');
  const layout = read('../src/components/ConsoleLayout.jsx');
  assert.match(layout, /const health = useApi\(storeRoute \? '\/api\/health' : null, auth, tick\);/);
  assert.match(layout, /const siemNow = storeRoute \? healthStatus\(health\) : connectionStatus\(states, mode\);/);
  assert.match(layout, /<Sidebar [^\n]* siem=\{siem\} \/>/);
  assert.match(layout, /<TopBar [^\n]*siem=\{siem\}/);
});

test('2: the line sits just above the pin on the sidebar: words when open, the dot alone in the rail, state and time in its tooltip', () => {
  const side = props => html(createElement(Sidebar, {pathname: '/console', query: '', pin: {pinned: true, canPin: true, toggle() {}}, external: {}, ...props}));
  const live = side({siem: {status: 'live', checkedAt: Date.UTC(2026, 11, 4, 1, 57, 43)}});
  assert.match(live, /<p class="nav-siem live" title="SIEM 연결됨 · 마지막 확인 10:57:43"><i class="nav-siem-dot" aria-hidden="true"><\/i><span class="nav-more">SIEM 연결됨<\/span><\/p><button type="button" class="nav-pin"/);
  assert.match(side({siem: {status: 'error', checkedAt: null}}), /<p class="nav-siem failed" title="SIEM 연결 끊김" role="alert">/);
  assert.ok(!side({}).includes('nav-siem'), 'no line without a state from the layout');
  const css = read('../src/styles/shell.css');
  assert.match(css, /^\.nav-siem-dot \{ flex: none; width: 8px; height: 8px; margin: 0 23px; border-radius: 50%; background: var\(--text-3\); \}$/m);
  assert.match(css, /^\.nav-siem\.live \.nav-siem-dot \{ background: var\(--ok\); \}$/m);
  assert.match(css, /^\.nav-siem\.failed \{ color: var\(--danger\); font-weight: 500; \}$/m);
  // every console screen has it, the ticket screens too
  const layout = pathname => html(createElement(ConsoleLayout, {auth: 'x', username: 'analyst', pathname, search: '', onLogout: () => {}}));
  for (const path of ['/console', '/console/tickets', '/console/mdr', '/console/escalations']) assert.match(layout(path), /<p class="nav-siem " title="SIEM 확인 중">/, path);
});
