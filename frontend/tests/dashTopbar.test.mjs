// Dashboard 상단 바·SIEM 연결 상태·수치 네 칸(2026-12-04).
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {DETAIL_KEYS, MENU_RESET, detailCount, filterParams, parseFilters} from '../src/lib/filters.js';
import {AI_TIP, DETECT_TIP, KPI_LABELS, MDR_TIP, aiCell, blockCell, detectCell, kpiCells, mdrCell} from '../src/lib/kpiCells.js';
import {CANDIDATE_KINDS, PENDING_NOTE, candidateTab} from '../src/lib/ml.js';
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

test('2: the line sits at the foot of the sidebar: words when open, the dot alone in the rail, state and time in its tooltip', () => {
  const side = props => html(createElement(Sidebar, {pathname: '/console', query: '', pin: {pinned: true, canPin: true, toggle() {}}, external: {}, ...props}));
  const live = side({siem: {status: 'live', checkedAt: Date.UTC(2026, 11, 4, 1, 57, 43)}});
  assert.match(live, /<p class="nav-siem live" title="SIEM 연결됨 · 마지막 확인 10:57:43"><i class="nav-siem-dot" aria-hidden="true"><\/i><span class="nav-more">SIEM 연결됨<\/span><\/p><\/aside>$/);  // 12/4 둘째 지시: 고정 버튼은 로고 줄로, 맨 아래는 이 줄만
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

test('2: the pin is a small icon button at the right of the logo row, only while the sidebar is open; teal when pinned', () => {
  const side = pin => html(createElement(Sidebar, {pathname: '/console', query: '', pin, external: {}, siem: {status: 'live', checkedAt: null}}));
  const pinned = side({pinned: true, canPin: true, toggle() {}});
  assert.match(pinned, /<div class="sidebar-head"><button type="button" class="sidebar-brand"[^>]*>.*?<\/button><button type="button" class="nav-pin" aria-pressed="true" aria-label="고정 해제" title="고정 해제"><svg/s);
  assert.match(side({pinned: false, canPin: true, toggle() {}}), /class="nav-pin" aria-pressed="false" aria-label="펼친 채 고정" title="펼친 채 고정"/);
  assert.ok(!pinned.includes('nav-more">고정 해제') && !pinned.includes('nav-more">펼친 채 고정'), 'no row of its own at the foot');
  assert.ok(pinned.trimEnd().endsWith('</p></aside>'), 'the foot is the SIEM line alone');
  const css = read('../src/styles/shell.css');
  assert.match(css, /^\.nav-pin \{ display: none; \}$/m, 'hidden by default: in the rail and in a window too narrow to pin');
  assert.match(css, /^  \.sidebar:not\(\[data-nav="rail"\]\) \.nav-pin \{ display: inline-grid; flex: none; place-items: center; width: 28px; min-height: 28px; height: 28px; margin-right: 12px;[^}]*border: 1px solid var\(--sep\);[^}]*color: var\(--text-2\); \}$/m);
  assert.match(css, /^  \.sidebar:not\(\[data-nav="rail"\]\) \.nav-pin\[aria-pressed=true\] \{ border-color: var\(--accent\); background: var\(--btn-bg\); color: var\(--accent\); \}$/m);
  assert.match(css, /^\.sidebar-head \{ display: flex; align-items: center; \}$/m);
  assert.match(read('../src/components/Sidebar.jsx'), /<button type="button" className="nav-pin" aria-pressed=\{pinned\} aria-label=\{pinTip\} title=\{pinTip\} onClick=\{pin\?\.toggle\}>/, 'a real button: Tab and Enter/Space reach it');
});

// ── 3. 수치 네 칸 ──────────────────────────────────────────────────────────────────────────────────────────────────
const ok = data => ({data, error: '', loading: false});
const KPI = {cards: {ids_detections: {value: 120}, fw_block: {value: 50, attack_sources: 30}},
             suricata_actions: [{action: 'Drop', count: 80}, {action: 'wDrop', count: 4}, {action: 'alert', count: 36}]};
const AI = {mode: 'live', value: 12, sources: 3, threshold: 38};
const MDR = {mode: 'live', value: 4, total: 9, hosts: 2, levels: {critical: 0, high: 0, medium: 4}, tone: 'warn'};

test('3: four cells in order, each number with its name and one line; colour only where something needs doing', () => {
  // 12/4 셋째 지시: 칸 순서는 탐지, 차단, 단말 탐지(MDR), AI 칸(값·문구·색·이동 화면은 그대로). 12/5: AI 칸 이름은 'AI 위험 판정'.
  const [detect, block, mdr, ai] = kpiCells({kpi: ok(KPI), ai: ok(AI), mdr: ok(MDR), excludeSystem: true, search: '?range=7d'});
  assert.deepEqual([detect, block, mdr, ai].map(c => c.label), ['탐지', '차단', '단말 탐지(MDR)', 'AI 위험 판정']);
  assert.deepEqual(Object.values(KPI_LABELS), ['탐지', '차단', '단말 탐지(MDR)', 'AI 위험 판정']);
  // 12/4 작은 글씨 시안 확정: 차단 'IPS n + 방화벽 n', 단말 탐지 '전체 n 중 Medium 이상', AI '미탐 의심 n · 출발지 n'(이 AI 답에는
  // 미탐 의심 수가 없어 —). 12/5 지시: 탐지 = IPS 경보 120 + 방화벽 30(차단 칸과 같은 수), 'IPS n + 방화벽 n', 경보만은 툴팁으로.
  assert.deepEqual([detect.value, detect.tone, detect.sub], [150, '', [{text: 'IPS 120 + 방화벽 30'}]]);
  assert.equal(detect.tip, DETECT_TIP(true) + '. 이 중 경보만(차단 안 됨) 36');
  assert.equal(detectCell(ok({...KPI, suricata_actions: [{action: 'Drop', count: 3}]}), '').sub.length, 1, 'one plain line, no colour');
  assert.deepEqual([block.value, block.tone, block.sub], [110, '', [{text: 'IPS 80 + 방화벽 30'}]], 'Drop + FW, the would-drop rule is not a block');
  assert.equal(block.tip, 'IPS Drop 판정 + 방화벽 차단(외부 출발지, 잡음 제외)');  // 12/4 둘째 지시: '공격 출발지' → '외부 출발지'(계산 그대로)
  assert.equal(blockCell(ok(KPI), '', false).tip, 'IPS Drop 판정 + 방화벽 차단(외부 출발지, 잡음 포함)');
  // 12/4 둘째 지시: 보조 문구는 '출발지 n'(38점 이상 요청을 보낸 출발지 수)이고 주황 강조가 없다. 툴팁은 출발지 기준 설명.
  assert.deepEqual([ai.value, ai.tone, ai.sub], [12, '', [{text: '미탐 의심 — · 출발지 3'}]]);
  assert.equal(ai.tip, 'AI 기반 위험도 판정 모델이 38점 이상으로 판정한 웹 요청(서버 도달 기준)\n선택 기간·공격자 필터 기준\n출발지: 그 요청을 보낸 출발지 IP 수'
    + '\n미탐 의심: 같은 출발지에서 ±60초 안에 Suricata 경보가 없던 요청(이벤트 탐색 유형과 같은 기준)');
  assert.equal(AI_TIP(40).split('\n')[0], 'AI 기반 위험도 판정 모델이 40점 이상으로 판정한 웹 요청(서버 도달 기준)');  // 12/5 첫 줄
  assert.ok(!ai.tip.includes('판정 대기') && aiCell(ok({...AI, sources: 9}), '').sub.every(part => !part.tone));
  assert.deepEqual([mdr.value, mdr.tone, mdr.sub], [4, 'warn', [{text: '전체 9 중 Medium 이상'}]]);
  assert.equal(mdrCell(ok({...MDR, tone: 'danger'}), '').tone, 'danger');
  assert.ok(mdr.tip.startsWith(MDR_TIP) && mdr.tip.endsWith('Critical 0 · High 0 · Medium 4'));
  assert.match(MDR_TIP, /공격자 필터는 적용하지 않음/);
  // 12/4 셋째 지시: 첫 줄만 'CrowdStrike Falcon(EDR) …'. 나머지 줄과 칸 이름의 'MDR'은 그대로.
  assert.deepEqual(MDR_TIP.split('\n'), ['CrowdStrike Falcon(EDR) 탐지 중 Medium 이상 · 선택 기간 기준', '등급은 단말 탐지(MDR) 화면과 같은 기준', '공격자 필터는 적용하지 않음']);
  assert.equal(mdr.label, '단말 탐지(MDR)');
});

test('3: each cell opens its own screen with the dashboard\'s filters; the AI cell opens the event list with its AI condition', () => {
  const cells = kpiCells({kpi: ok(KPI), ai: ok(AI), mdr: ok(MDR), excludeSystem: true, search: '?range=7d&attacker=a1'});
  // 12/4 넷째 지시(권고 A): AI 칸은 '판정 대기' 탭이 아니라 같은 기준의 웹 요청 목록(이벤트 탐색 ?ai=suspect)을 연다. 판정 대기 탭은 그대로 있다.
  assert.deepEqual(cells.map(c => c.href), ['/console/detections?range=7d&attacker=a1', '/console/firewall?range=7d&attacker=a1',
    '/console/mdr?range=7d&attacker=a1', '/console/events?range=7d&attacker=a1&source=fiveeyes_web&ai=suspect']);
  assert.equal(candidateTab('?range=7d&kind=pending'), 'pending');
  assert.equal(candidateTab('?kind=normal'), 'normal');
  for (const odd of ['', '?kind=waiting', '?kind=constructor']) assert.equal(candidateTab(odd), 'rule', odd);
  assert.equal(CANDIDATE_KINDS.pending, '판정 대기');
  const page = html(createElement(ConsoleContext.Provider, {value: {auth: 'x', tick: 0, rawSearch: '?kind=pending'}}, createElement(AiCandidatesPage)));
  assert.match(page, /<button type="button" aria-pressed="true">판정 대기<\/button>/);
  assert.ok(page.includes(`<p class="form-note">${PENDING_NOTE}</p>`));
});

test('3: a cell that cannot get its value shows — and why, and the others are untouched', () => {
  const failed = {data: null, error: 'Splunk TLS/network/response failure', loading: false};
  const cells = kpiCells({kpi: ok(KPI), ai: failed, mdr: ok(MDR), excludeSystem: true, search: ''});
  assert.deepEqual(cells.map(c => c.value), [150, 110, 4, null]);
  assert.equal(cells[3].tip, '값을 가져오지 못했습니다: Splunk TLS/network/response failure');
  assert.equal(cells[3].sub, null);
  assert.equal(cells[3].href, null, 'nothing to open when the AI list is off or unreachable');
  const kpiDown = kpiCells({kpi: failed, ai: ok(AI), mdr: ok(MDR), excludeSystem: true, search: ''});
  assert.deepEqual(kpiDown.map(c => c.value), [null, null, 4, 12]);
  const demoAi = aiCell(ok({mode: 'demo', value: null, sources: null, note: 'DEMO 모드에서는 AI 기록을 조회하지 않습니다'}), '');
  assert.deepEqual([demoAi.value, demoAi.sub, demoAi.tip], [null, null, 'DEMO 모드에서는 AI 기록을 조회하지 않습니다']);
  const demo = mdrCell(ok({mode: 'demo', value: null, note: 'DEMO 모드에서는 단말 탐지를 조회하지 않습니다'}), '');
  assert.deepEqual([demo.value, demo.tip], [null, 'DEMO 모드에서는 단말 탐지를 조회하지 않습니다']);
  const markup = html(createElement(Overview.Kpis, {kpi: ok(KPI), ai: failed, mdr: ok(MDR)}));
  assert.match(markup, /<article class="kpi" title="값을 가져오지 못했습니다: Splunk TLS\/network\/response failure"><strong class="countup">—<\/strong><span class="kpi-name">AI 위험 판정<\/span><small class="kpi-hold" aria-hidden="true">미탐 의심 88 · 출발지 8<\/small><\/article>/);
  assert.match(markup, /<a href="\/console\/mdr" class="kpi" title="[^"]*"><strong class="countup kpi-warn">4<\/strong><span class="kpi-name">단말 탐지\(MDR\)<\/span>/);
});

test('3: the cells read what the screen already searched, plus one AI and one MDR search, failing apart from the screen', () => {
  const page = read('../src/pages/OverviewPage.jsx');
  assert.match(page, /const kpi = useData\('\/api\/kpi', 'compare=false'\);/);
  assert.match(page, /const ai = useApi\(`\/api\/ml\/kpi\?\$\{query\}`, auth, tick\);/);
  assert.match(page, /const mdr = useApi\(`\/api\/mdr\/summary\?\$\{query\}`, auth, tick\);/);
  assert.ok(!page.includes('active_attacker_ips') && !page.includes('활성 공격자 IP</'), 'the 활성 공격자 IP cell is gone (it is in 공격자·출발지)');
  assert.ok(!/<svg|lucide/.test(page.slice(page.indexOf('export function Kpis'), page.indexOf('// 공격자 현황'))), 'no icons in the cells');
});
