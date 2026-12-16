// 메인 대시보드 배치 개편과 콘솔 공통 수정(2026-12-03), 항목별 시험.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {EXTERNAL_GROUP} from '../src/lib/externalTools.js';
import {DAILY_REPORT, MENU_GROUPS, TICKETS_PATH, ESCALATIONS_PATH} from '../src/lib/menu.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');

let server, Sidebar, ConsoleLayout, Overview, ConsoleContext;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  Sidebar = (await server.ssrLoadModule('/src/components/Sidebar.jsx')).default;
  ConsoleLayout = (await server.ssrLoadModule('/src/components/ConsoleLayout.jsx')).default;
  Overview = await server.ssrLoadModule('/src/pages/OverviewPage.jsx');
  ({ConsoleContext} = await server.ssrLoadModule('/src/lib/console.js'));
});
const context = (excludeSystem = true) => ({auth: 'x', tick: 0, query: 'range=24h', report: () => {}, filters: {excludeSystem}, eventsHref: () => '/console/events', search: '?range=7d',
  options: {attackers: [{id: 'artex', name: 'Artex', label: '자동 공격'}], threat_groups: []}});
const dashboard = excludeSystem => renderToStaticMarkup(createElement(ConsoleContext.Provider, {value: context(excludeSystem)}, createElement(Overview.default, {onDetail: () => {}})));
after(() => server.close());
const sidebar = props => renderToStaticMarkup(createElement(Sidebar, {pathname: '/console', query: '', pin: {pinned: false, canPin: false, toggle() {}}, external: {}, ...props}));
const layout = (pathname, search = '') => renderToStaticMarkup(createElement(ConsoleLayout, {auth: 'x', username: 'analyst', pathname, search, onLogout: () => {}}));

// ── 5. 사이드바 묶음 이름 ──────────────────────────────────────────────────────────────────────────────────────────
test('5: the group of outside tools is named 바로가기, in its title and in its name for a screen reader', () => {
  assert.equal(EXTERNAL_GROUP, '바로가기');
  const page = sidebar({external: {splunk: 'https://splunk.example:8000'}});
  assert.match(page, /<div class="nav-external" role="group" aria-label="바로가기"><span class="nav-group-title" aria-hidden="true"><span class="nav-more">바로가기<\/span><\/span>/);
  assert.ok(!page.includes('외부 도구'));
});

// ── 4. 일일 보고서 위치 ────────────────────────────────────────────────────────────────────────────────────────────
test('4: 일일 보고서 is the last item of the group that holds the tickets and the escalations', () => {
  assert.deepEqual(DAILY_REPORT, {group: '대응', label: '일일 보고서'});
  assert.deepEqual(MENU_GROUPS.find(([title]) => title === DAILY_REPORT.group)[1], [TICKETS_PATH, ESCALATIONS_PATH]);
  const page = sidebar({onDailyReport() {}});
  const group = /<div class="nav-group" role="group" aria-label="대응">(.*?)<\/div>/s.exec(page)[1];
  assert.match(group, /CERT 이관<\/span><\/a><button type="button" class="nav-item nav-action" aria-haspopup="dialog" title="일일 보고서"><svg[^>]*>.*?<\/svg><span class="nav-label nav-more">일일 보고서<\/span><\/button>$/s);
  assert.equal(page.split('일일 보고서</span>').length, 2, 'once, in that group only');
  assert.ok(!sidebar({}).includes('일일 보고서'), 'not drawn without something to open');
});

test('4: it is a button, not a screen: never the chosen item, and the same row as a link', () => {
  const page = sidebar({onDailyReport() {}, pathname: '/console/tickets'});
  assert.equal(page.split('aria-current="page"').length, 2, 'the tickets item alone is chosen');
  assert.match(read('../src/styles/shell.css'), /^button\.nav-item \{ width: 100%; min-height: 0; gap: 0; justify-content: flex-start; padding: 0; border: 0; border-radius: 0; background: transparent; text-align: left; \}$/m);
});

test('4: every screen has it in the sidebar; the filter row has no report button any more', () => {
  for (const path of ['/console', '/console/attackers', '/console/web', '/console/tickets', '/console/escalations', '/console/mdr']) {
    assert.equal(layout(path).split('<span class="nav-label nav-more">일일 보고서</span></button>').length, 2, path);
  }
  const source = read('../src/components/ConsoleLayout.jsx');
  assert.ok(!source.includes('extra={pathname === DASHBOARD_PATH && <button'));
  assert.match(source, /onDailyReport=\{openDaily\} dailyRef=\{dailyButton\}/);
  assert.match(source, /const closeDaily = useCallback\(\(\) => \{ setDailyOpen\(false\); dailyButton\.current\?\.focus\(\); \}, \[\]\);/);
});

// ── 1. 메인 대시보드 배치 ──────────────────────────────────────────────────────────────────────────────────────────
test('1: first row is the path map and a side column; the side column holds the numbers, 탐지 유형 and 공격자·출발지, in that order', () => {
  const page = dashboard();
  assert.match(page, /^<div class="dash-top"><article class="panel center-panel">/);
  const [map, side] = page.slice(0, page.indexOf('<h2 class="panel-title">실시간 로그')).split('<div class="col dash-side">');
  for (const part of ['공격 경로 맵', '공격 피드', '계층별 도달', 'class="path-map"', 'class="map-legend"']) assert.ok(map.includes(part), part);
  const order = ['<section class="kpis"', '<h2 class="panel-title">탐지 유형', '<h2 class="panel-title">공격자·출발지'].map(mark => side.indexOf(mark));
  assert.ok(order[0] === 0 && order[0] < order[1] && order[1] < order[2], String(order));
  // 둘째 줄은 실시간 로그 하나(전체 폭), 맨 아래는 수집 상태 줄
  const rest = page.slice(page.indexOf('</div></div><article class="panel ">') + '</div></div>'.length);
  assert.match(rest, /^<article class="panel "><div class="panel-head"><h2 class="panel-title">실시간 로그/);
  assert.ok(rest.indexOf('class="quality"') > rest.indexOf('실시간 로그') && rest.split('<article').length === 2, 'one panel, then the quality line');
});

test('1: gone from the dashboard are the row of five numbers, 티켓 처리 현황 and IPS 판정 분포; two pairs of panels are one each', () => {
  const page = dashboard();
  // 12/4 수치 칸 개편: 칸은 넷이고 링크다. 차단 칸 툴팁에 'IPS Drop 판정'이라는 말이 있으므로 칸 이름으로만 본다.
  for (const gone of ['티켓 처리 현황', 'IPS 판정 분포', '위협 추이', '유형별 분포', '<span class="kpi-name">공격 관련 이벤트</span>', 'FW 차단', 'kpi-name">IPS Drop 판정', 'class="three-col"', 'class="bottom-row"']) assert.ok(!page.includes(gone), gone);
  assert.equal(page.split('<article class="panel').length - 1, 4, '공격 경로 맵, 탐지 유형, 공격자·출발지, 실시간 로그');
  assert.equal(page.split('class="kpi"').length - 1, 4);
});

test('1: 탐지 유형 has the trend on the left, the donut and the type list on the right, and no legend over the chart', () => {
  const source = read('../src/pages/OverviewPage.jsx');
  const panel = source.slice(source.indexOf('function ThreatPanel('), source.indexOf('/** Name, count and share next to every slice'));
  assert.match(panel, /<div className="split">\n\s*<TrendLines trend=\{d\.trend\} series=\{d\.trend\.series\.map\(s => \[s, s, typeColor\(s\)\]\)\} height=\{TREND_HEIGHT\} marks=\{options\?\.anomaly_periods\} \/>\n\s*<TypeDonut distribution=\{d\.distribution\} eventsHref=\{eventsHref\} \/>\n\s*<\/div>/);
  assert.ok(!panel.includes('<Legend'), 'the type list is the legend: the same colours (typeColor)');
  assert.match(read('../src/lib/consoleCharts.js'), /export function typeSlices\(distribution, maxSlices = 8\)/, 'the rule of eight types is kept');
  assert.match(dashboard(), /<h2 class="panel-title">탐지 유형<span class="sep">\|<\/span><span class="sub">빈 구간은 0으로 표시 · 경보 기준<\/span><\/h2>/);
});

test('1: 공격자·출발지 has 공격자 현황 on the left and Top 차단 출발지 on the right, with its note and the 전체 보기 link', () => {
  const page = dashboard();
  const panel = page.slice(page.indexOf('<h2 class="panel-title">공격자·출발지'), page.indexOf('<h2 class="panel-title">실시간 로그'));
  assert.match(panel, /^<h2 class="panel-title">공격자·출발지<\/h2><a href="\/console\/attackers\?range=7d" class="panel-link">전체 보기<\/a><\/div><div class="split"><div><h3 class="sub-title">공격자 현황<\/h3>/);
  assert.match(panel, /<\/div><div><h3 class="sub-title">Top 차단 출발지 <span class="muted">FW · 잡음 제외<\/span><\/h3>/);
  assert.ok(panel.indexOf('공격자 현황') < panel.indexOf('Top 차단 출발지'));
  assert.match(panel, /<small class="footnote">사설 IP라 국가·도시 정보 없음<\/small><\/div><\/div><\/article>/);
  assert.match(dashboard(false), /<h3 class="sub-title">Top 차단 출발지 <span class="muted">FW<\/span><\/h3>/);
});

test('1: widths — the side column is 40%, it goes under the map at 1431px, a split box stacks under 640px of its own width, the map never under 420px', () => {
  const css = read('../src/style.css');
  assert.match(css, /^\.dash-top \{ display: grid; grid-template-columns: minmax\(0, 1fr\) minmax\(0, 40%\); gap: 14px; align-items: stretch; \}$/m);
  assert.match(css, /^@media \(max-width: 1431px\) \{ \.dash-top \{ grid-template-columns: minmax\(0, 1fr\); \} \}$/m);
  assert.match(css, /^\.split-panel \{ container: split-panel \/ inline-size; \}$/m);
  assert.match(css, /^@container split-panel \(width < 640px\) \{ \.split \{ grid-template-columns: minmax\(0, 1fr\); \} \}$/m);
  assert.match(css, /^\.center-panel \{ display: flex; flex-direction: column; \}$/m);
  assert.match(css, /^\.center-panel > \.path-map \{ flex: 1 1 auto; height: auto; min-height: 420px; \}$/m);
  assert.match(css, /\.col > \.panel:last-child \{ flex: 1; \}/, 'the last box of the side column takes what the map leaves');
});

// ── 3. Dashboard 머리 ─────────────────────────────────────────────────────────────────────────────────────────────
// 12/4 둘째 지시: 12/3에는 Dashboard만 상단 바 하나에 경로·필터·도구를 넣고 제목 줄을 두지 않았다. 이제 다른 콘솔 화면과 같은
// 구성이다: 상단 바는 경로 + World view·알림·계정, 그 아래 제목 줄에 'Dashboard', 오른쪽에 필터 줄(공격자 화면과 같은 부품), 설명 줄.
test('3: the Dashboard has the bar every screen has — the path on the left, World view, alerts and the account on the right; no filters in it', () => {
  const page = layout('/console');
  const bar = /<header class="topbar"><div class="topbar-bar">(.*?)<\/div><\/header>/s.exec(page)[1];
  assert.match(bar, /^<p class="crumbs"><span>현황<\/span><i aria-hidden="true">›<\/i><b>Dashboard<\/b><\/p><div class="topbar-right">/);
  const marks = ['World view', 'class="alert-bell"', '<span class="avatar">AN</span>analyst ▾'];
  const at = marks.map(mark => bar.indexOf(mark));
  assert.ok(at.every((n, i) => n >= 0 && (i === 0 || n > at[i - 1])), marks.map((m, i) => `${m}@${at[i]}`).join(' '));
  for (const gone of ['class="filters"', 'topbar-merged', 'sr-only', 'class="status ', 'aria-label="로그아웃"']) assert.ok(!bar.includes(gone), gone);
});

test('3: the Dashboard has a title row like the other screens: Dashboard, the filter row at its right, its line under it', () => {
  const page = layout('/console');
  const head = /<div class="console-head">(.*?)<\/div><main|<div class="console-head">(.*?)<\/p><\/div>/s.exec(page);
  assert.ok(head, 'a title band');
  assert.match(page, /<div class="console-head"><div class="title-row"><div><h1>Dashboard<\/h1>/);
  const row = page.slice(page.indexOf('<div class="title-row">'), page.indexOf('<p class="screen-note">'));
  const marks = ['<h1>Dashboard</h1>', '<div class="filters">', '공격자', '>1시간<', '>24시간<', '>7일<', '기간 지정 ▾', '>필터 ▾<', 'aria-label="새로고침"', '자동 60초'];
  const at = marks.map(mark => row.indexOf(mark));
  assert.ok(at.every((n, i) => n >= 0 && (i === 0 || n > at[i - 1])), marks.map((m, i) => `${m}@${at[i]}`).join(' '));
  assert.ok(page.includes('<p class="screen-note">공격 경로·탐지·차단 현황 · 선택 기간 기준</p></div>'), 'the line under the title row');
  assert.equal(page.split('<h1').length, 2);
  assert.ok(!page.includes('위협 관제 대시보드'), 'the old title is gone');
  assert.match(page, /<\/p><\/div><div class="dash-top">/, 'the screen starts under the title band');
  // the same parts as the attackers screen: the same title row, the same filter row
  const attackers = layout('/console/attackers');
  const rowOf = html => /<div class="title-row"><div><h1>[^<]*<\/h1>(.*?)<div class="filters">/s.exec(html)[1];
  assert.equal(rowOf(page), rowOf(attackers), 'what sits between the title and the filter row is the same');
});

test('3: every other screen keeps its bar and its title row as they were', () => {
  // 12/4 상단 바 개편: 필터 줄이 있는 화면은 갱신 묶음(⟳ · 시각 · 자동 60초)이 필터 줄 끝에 있다.
  // 12/4 둘째 지시: 제목 아래 'FIVE_EYES' 줄은 어느 화면에도 없다. 필터 줄이 없는 화면(티켓, 단말 탐지)은 그 줄에 있던 마지막 검색과
  // 60초 자동 갱신 대신 같은 갱신 묶음을 제목 줄 오른쪽에 둔다(티켓 화면의 시각은 마지막 조회).
  for (const [path, title, filters] of [['/console/attackers', '공격자', true], ['/console/firewall', '방화벽', true], ['/console/events', '이벤트 탐색', true], ['/console/tickets', '관제 티켓', false], ['/console/mdr', '단말 탐지(MDR)', false]]) {
    const page = layout(path);
    assert.match(page, /<header class="topbar"><div class="topbar-bar"><p class="crumbs">.*?<\/p><div class="topbar-right">/s, path);
    const right = filters ? '<div class="filters">' : '<div class="seg refresh-seg" role="group" aria-label="갱신">';
    assert.match(page, new RegExp(`<div class="console-head"><div class="title-row"><div><h1>${title.replace(/[()]/g, '\\$&')}</h1></div>${right}`), path);
    assert.equal(page.includes('<div class="filters">'), filters, path);
    assert.ok(!page.includes('60초 자동 갱신') && !page.includes('FIVE_EYES · ') && !page.includes('class="subline"'), path);
    assert.ok(page.includes('자동 60초'), path);
    assert.ok(!page.includes('sr-only">' + title), path);
  }
  assert.match(layout('/console/tickets'), /title="조회 중">조회 중<\/button>/, 'the ticket screens read the store, they do not search');
});

test('3: the last search shows the time of day in the refresh group and the whole date in its tooltip, on every screen', () => {
  const source = read('../src/components/ConsoleLayout.jsx');
  // 12/4 상단 바 개편: 시각은 갱신 묶음(components/FilterBar RefreshGroup)의 버튼이고 날짜는 그 툴팁이다. 바의 따로 된 줄(barMeta)은 없다.
  // 12/4 둘째 지시: Dashboard도 제목 줄의 필터 줄에 갱신 묶음이 있다(상단 바에 넣던 merged·center는 없다). 필터 줄이 없는 화면도 갱신 묶음.
  assert.ok(!source.includes('barMeta') && !source.includes('merged') && !source.includes('center=') && !source.includes('autoSwitch'));
  assert.match(read('../src/components/FilterBar.jsx'), /title=\{lastSearch \? `\$\{label\} \$\{fullStamp\(lastSearch\)\} · 누르면 새로고침` : waiting\} onClick=\{refresh\}>\n\s*\{lastSearch \? clock\(lastSearch\) : waiting\}/);
  assert.match(source, /const hasFilterBar = !storeRoute && !mdrRoute;/);
  assert.match(source, /\{hasFilterBar \? filterBar : refreshOnly\}/);
  assert.match(source, /label=\{storeRoute \? '마지막 조회' : '마지막 검색'\} waiting=\{storeRoute \? '조회 중' : '검색 중'\}/);
  assert.match(source, /<TopBar pathname=\{pathname\} query=\{linkQuery\} siem=\{siem\} username=\{username\} onLogout=\{onLogout\} aiMenu=\{Boolean\(mlMeta\)\} \/>/);
});

test('3: no screen has the merged bar any more; the plain bar is what it was', () => {
  const css = read('../src/styles/shell.css');
  const rule = selector => css.split('\n').find(line => line.startsWith(selector + ' {'));
  // 12/4 둘째 지시: 12/3의 .topbar-merged 규칙(바 안 필터 칸, 1480px에서 둘째 줄)은 쓸 곳이 없어 지웠다.
  assert.ok(!css.includes('topbar-merged') && !css.includes('@container topbar'));
  assert.ok(!read('../src/components/TopBar.jsx').includes('center'));
  assert.equal(rule('.topbar'), '.topbar { position: sticky; top: 0; z-index: 5; height: 64px; padding: 8px var(--gutter) 8px 0; background: var(--console-ground); }');
});

// ── 6. 글자 크기 ───────────────────────────────────────────────────────────────────────────────────────────────────
const STEPS = {9: 13, 10: 13, 11: 13, 12: 14, 13: 15, 14: 16, 15: 17, 16: 18, 18: 21, 20: 23, 22: 25, 28: 32};
const bare = text => text.replace(/\/\*[\s\S]*?\*\//g, '');
// The steps of the rule for `selector` that defines them (tokens.css has a second :root rule, for the colours).
const steps = (css, selector) => Object.fromEntries([...css.matchAll(new RegExp(`(?:^|\\n)${selector} \\{([^}]*)\\}`, 'g'))]
  .flatMap(m => [...m[1].matchAll(/--fs-(\d+): (\d+)px;/g)]).map(m => [m[1], Number(m[2])]));

test('6: the console has every type step about 15% larger and nothing under 13px; the root keeps the old sizes for the intro and the login screen', () => {
  const root = steps(bare(read('../src/styles/tokens.css')), ':root');
  const console = steps(bare(read('../src/style.css')), '\\.console, \\.alert-toasts\\.on-console');
  assert.deepEqual(Object.keys(root), Object.keys(STEPS).map(String));
  for (const [step, size] of Object.entries(STEPS)) {
    assert.equal(root[step], Number(step), `root ${step}`);
    assert.equal(console[step], size, `console ${step}`);
    assert.ok(size >= 13, `${step}: ${size}`);
    if (Number(step) >= 12) assert.ok(size / Number(step) >= 1.12 && size / Number(step) <= 1.17, `${step} → ${size}: about 15%`);
  }
  assert.match(read('../src/style.css'), /^\.console \{ font-size: var\(--fs-14\); \}$/m, 'text with no size of its own: 16px on the console');
});

test('6: no rule of the console names a size in px; the intro\'s and the login screen\'s rules are untouched', () => {
  const css = bare(read('../src/style.css'));
  const intro = css.slice(css.indexOf('.intro {'), css.indexOf('textarea {'));
  for (const [name, text] of [['style.css', css.replace(intro, '')], ['shell.css', bare(read('../src/styles/shell.css'))], ['mdr.css', bare(read('../src/styles/mdr.css'))], ['tickets.css', bare(read('../src/styles/tickets.css'))]]) {
    const left = [...text.matchAll(/[^{}]*\{[^{}]*font-size: \d+px[^{}]*\}/g)].map(m => m[0].trim().split('{')[0].trim());
    assert.deepEqual(left, [], name);
  }
  assert.ok((intro.match(/font-size: \d+px/g) || []).length >= 40, 'the intro keeps its own px sizes');
  assert.ok(!read('../src/styles/login.css').includes('--fs-'));
});

test('6: the chart text and the alert toasts follow the console steps; the boxes, the icons and the chart heights do not grow', () => {
  const charts = read('../src/components/Charts.jsx');
  assert.match(charts, /const tick = \{fill: CHART\.tick, fontSize: 11\};/, 'the attribute stays 11 for the intro; the console rule sets 13px');
  assert.match(charts, /fill: MARK_COLOR, fontSize: 13\}\} \/>/, 'the anomaly band name: the console\'s smallest size');
  assert.match(charts, /export const CONSOLE_Y = 52;/);
  assert.equal((charts.match(/width=\{CONSOLE_Y\}/g) || []).length, 2, 'bars and lines');
  assert.match(charts, /export function StackedArea\(\{trend, series, height = 200, marks, yWidth = 44\}\)/);
  for (const page of ['FirewallPage', 'DetectionsPage']) assert.match(read(`../src/pages/${page}.jsx`), /yWidth=\{CONSOLE_Y\}/, page);
  assert.ok(!read('../src/pages/IntroPage.jsx').includes('yWidth'), 'the intro\'s charts keep 44px');
  assert.match(read('../src/components/AlertCenter.jsx'), /\(pathname\.startsWith\('\/console'\) \? ' on-console' : ''\)/);
  // 상자·아이콘 크기는 그대로(화면 전체 확대가 아님)
  const css = read('../src/style.css');
  assert.match(css, /^button \{ display: inline-flex; align-items: center; justify-content: center; gap: 8px; min-height: 36px;/m);
  assert.match(css, /^\.panel \{ min-width: 0; padding: 20px;/m);
  assert.ok(!/zoom:|transform: scale\(1\.1/.test(css));
});

test('6: the fixed-width columns that held text were widened for the larger type', () => {
  const css = read('../src/style.css');
  for (const [selector, columns] of [['.modal dl', '150px 1fr'], ['.profile-grid', '96px 1fr'], ['.iface-row', '150px minmax(0, 1fr) 68px'], ['.swimlanes', '64px minmax(0, 1fr)'],
                                     ['.daily-header', '124px 1fr'], ['.dist-row', '108px minmax(0, 1fr) 52px'], ['.mini-layer', '150px minmax(0, 1fr) 60px'],
                                     ['.type-list > a, .type-list > div', '8px minmax(0, 1fr) auto 54px']]) {
    assert.ok(css.includes(`${selector} { display: grid; grid-template-columns: ${columns};`), selector);
  }
  assert.match(read('../src/styles/motion.css'), /\.skeleton \{[^}]*margin: var\(--fs-13\) 0;/, 'the loading block keeps the paragraph\'s 1em margin');
});
