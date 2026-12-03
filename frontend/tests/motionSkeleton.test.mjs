// Console motion, step 2: the loading skeleton in Load (plan 2026-11-30, sections 4-2, 6-2; decisions D4, D5),
// and after the first screen check (11-30): no role on the skeleton, KPI cards and Dashboard panels keep their height;
// after the second: the type list ghost no longer makes its column taller than the map.
import assert from 'node:assert/strict';
import {readFileSync, readdirSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const rules = read('../src/styles/motion.css').replace(/\/\*[\s\S]*?\*\//g, '');
const rule = selector => {
  const found = rules.split('}').map(r => r.split('{')).find(([s]) => s.trim() === selector);
  assert.ok(found, `rule ${selector}`);
  return found[1];
};
const px = (text, property) => new RegExp(`(?:^|[;\\s])${property}: ([^;]+);`).exec(text)[1].split(' ').map(v => parseFloat(v));
const count = (text, pattern) => (text.match(pattern) || []).length;

let server, Load, Overview, Kpis, ConsoleContext;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  ({Load} = await server.ssrLoadModule('/src/components/Panel.jsx'));
  const page = await server.ssrLoadModule('/src/pages/OverviewPage.jsx');
  Overview = page.default; Kpis = page.Kpis;
  ({ConsoleContext} = await server.ssrLoadModule('/src/lib/console.js'));
});
after(() => server.close());

const html = props => renderToStaticMarkup(createElement(Load, props, d => createElement('b', null, d.text)));
const BAR = '<span class="skeleton-bar" aria-hidden="true"></span>';
const WORDS = '<p class="empty">조회 중…</p>';

test('loading: the same words between still bars, with no role; failure and content are what they were', () => {
  assert.equal(html({state: {data: null, error: '', loading: true}}), `<div class="skeleton">${BAR}${WORDS}${BAR}</div>`);
  assert.equal(html({state: {data: null, error: '시간 초과', loading: false}}), '<p class="load-error" role="alert">조회 실패: 시간 초과</p>');
  assert.equal(html({state: {data: {text: '12'}, error: '', loading: false}}), '<b>12</b>');
  // a refresh keeps the old data on screen (lib/useApi), so no skeleton and nothing to replay
  assert.equal(html({state: {data: {text: '12'}, error: '', loading: true}}), '<b>12</b>');
});

test('loading with a ghost: the content\'s structure is laid out hidden and inert, the words are drawn over it', () => {
  const ghost = createElement('div', {className: 'ticket-summary'}, createElement('a', {href: '/x'}, '접수'));
  assert.equal(html({state: {data: null, error: ''}, ghost}),
    '<div class="skeleton skeleton-held"><div class="skeleton-ghost" aria-hidden="true" inert=""><div class="ticket-summary"><a href="/x">접수</a></div></div>'
    + `<div class="skeleton-cover">${BAR}${BAR}${WORDS}${BAR}${BAR}</div></div>`);
  assert.equal(html({state: {data: null, error: 'x'}, ghost}), '<p class="load-error" role="alert">조회 실패: x</p>');
  assert.equal(html({state: {data: {text: '12'}, error: ''}, ghost}), '<b>12</b>');
});

test('the plain skeleton is exactly as tall as the paragraph it replaces, margins included', () => {
  const common = read('../src/style.css');
  const [oldPadding] = /\.empty \{ padding: (\d+)px;/.exec(common).slice(1).map(Number);
  const oldFont = Number(/\.empty \{[^}]*font-size: (\d+)px;/.exec(common)[1]);   // the paragraph's default margin is 1em of this
  const block = rule('.skeleton'), words = rule('.skeleton > .empty'), bar = rule('.skeleton-bar');
  const [blockPad] = px(block, 'padding'), [wordsPad, wordsSide] = px(words, 'padding'), [barHeight] = px(bar, 'height');
  assert.equal(blockPad + barHeight + wordsPad, oldPadding, 'above the words');
  assert.equal(wordsSide, oldPadding, 'beside the words');
  assert.deepEqual(px(block, 'margin'), [oldFont, 0]);
  assert.deepEqual(px(words, 'margin'), [0]);
});

test('motion.css: a held skeleton takes its height from the ghost — no height is written for any panel', () => {
  assert.match(rule('.skeleton-held'), /position: relative; display: block; margin: 0; padding: 0;/);
  assert.match(rule('.skeleton-ghost'), /^\s*visibility: hidden;\s*$/);
  const cover = rule('.skeleton-cover');
  assert.match(cover, /position: absolute; inset: 0;/, 'the words and bars add no height');
  assert.match(cover, /container-type: size;/);
  const skeleton = rules.slice(rules.indexOf('.skeleton {'), rules.indexOf('.countup['));
  assert.ok(!/min-height:\s*\d|--skeleton-room|skeleton-room/.test(skeleton.replace(/@container \(min-height: \d+px\)/g, '')), 'no fixed panel height');
  // bars only where there is room: none in a short panel, two from 80px, four from 150px
  assert.match(rules, /\.skeleton-cover > \.skeleton-bar \{ display: none; \}/);
  assert.match(rules, /@container \(min-height: 80px\) \{ \.skeleton-cover > \.skeleton-bar:first-child, \.skeleton-cover > \.skeleton-bar:last-child \{ display: block; \} \}/);
  assert.match(rules, /@container \(min-height: 150px\) \{ \.skeleton-cover > \.skeleton-bar \{ display: block; \} \}/);
  assert.match(rule('.kpi-hold'), /^\s*visibility: hidden;\s*$/);
});

test('the bars are still and use what the design already has', () => {
  for (const selector of ['.skeleton', '.skeleton > .empty', '.skeleton-bar', '.skeleton-held', '.skeleton-ghost', '.skeleton-cover', '.kpi-hold']) {
    assert.ok(!/animation|transition|transform|opacity/.test(rule(selector)), selector);
  }
  const bar = rule('.skeleton-bar');
  assert.match(bar, /border-radius: var\(--radius\)/);
  assert.match(bar, /background: color-mix\(in srgb, var\(--sep\) \d+%, transparent\)/);
  assert.ok(!/#[0-9a-f]{3,8}\b|\brgba?\(|\bhsla?\(/i.test(rules.slice(rules.indexOf('.skeleton {'), rules.indexOf('@media (prefers-reduced-motion'))), 'no new color in the skeleton rules');
  for (const word of ['skeleton', 'kpi-hold']) assert.ok(!read('../src/style.css').includes(word), `style.css: ${word}`);
});

test('only the Dashboard passes ghosts; no screen names a fixed height any more', () => {
  const sources = [...readdirSync(new URL('../src/pages/', import.meta.url)).map(f => `../src/pages/${f}`), ...readdirSync(new URL('../src/components/', import.meta.url)).map(f => `../src/components/${f}`)].filter(f => f.endsWith('.jsx'));
  for (const file of sources) {
    const text = read(file);
    assert.ok(!/<Load [^>]*shape=/.test(text), `${file}: shape`);
    if (!file.endsWith('/OverviewPage.jsx')) assert.ok(!/<Load [^>]*ghost=/.test(text), `${file}: ghost`);
  }
  assert.equal(count(read('../src/pages/OverviewPage.jsx'), /<Load [^>]*ghost=/g), 10, 'nine panels and the feed box inside the path panel');
  assert.ok(!read('../src/components/Panel.jsx').includes('role="status"'));
});

// ── the Dashboard while everything is still loading ───────────────────────────────────────────────────────────────
const context = (options = {attackers: [{id: 'artex', name: 'Artex', label: '자동 공격'}, {id: 'kali', name: 'Kali', label: '수동 공격'}],
                           threat_groups: [{id: 'inject', label: '주입', color: '#FB7185'}, {id: 'recon', label: '정찰', color: '#60A5FA'}]}) => ({
  auth: 'x', tick: 0, query: 'range=24h', report: () => {}, filters: {excludeSystem: true}, eventsHref: () => '/console/events', search: '', options,
  ticketStats: {data: null, error: '', loading: true},
});
const dashboard = options => renderToStaticMarkup(createElement(ConsoleContext.Provider, {value: context(options)}, createElement(Overview, {onDetail: () => {}})));
const ghosts = page => page.split('<div class="skeleton skeleton-held">').slice(1).map(part => part.slice(0, part.indexOf('<div class="skeleton-cover">')));
const ghostWith = (page, mark) => { const found = ghosts(page).filter(g => g.includes(mark)); assert.equal(found.length, 1, mark); return found[0]; };

test('Dashboard, loading: every panel is a held skeleton with the words once each, nothing has role="status", nothing throws', () => {
  const page = dashboard();
  assert.equal(ghosts(page).length, 9);
  assert.equal(count(page, /조회 중…/g), 9);
  assert.ok(!page.includes('role="status"'));
  for (const ghost of ghosts(page)) assert.ok(ghost.startsWith('<div class="skeleton-ghost" aria-hidden="true" inert="">'), 'hidden from assistive tech and from the keyboard');
});

test('Dashboard, loading: each ghost is the panel\'s own structure with the rows the panel shows', () => {
  const page = dashboard();
  const tickets = ghostWith(page, 'class="ticket-summary"');
  for (const label of ['접수', '분석 중', 'CERT 이관', '종결', '이관 회신 대기', 'Critical·High 관제 미종결', '평균 처리 시간(접수 → 관제 종결)', '기록 없음']) assert.ok(tickets.includes(label), label);
  assert.equal(count(tickets, /<small>/g), 8, 'the same eight cells as the content');

  const verdicts = ghostWith(page, 'class="verdict-list"');
  assert.equal(count(verdicts, /<span><i><\/i>/g), 3);
  assert.match(verdicts, /<div class="donut" style="width:130px;height:130px"><\/div>/);
  assert.match(verdicts, /<small class="footnote">Drop 판정은 Suricata 로그 기준 · Inline IPS 모드<\/small>/);

  const attackers = ghostWith(page, 'class="attacker-list"');
  assert.equal(count(attackers, /class="attacker-row"/g), 2);
  assert.ok(attackers.includes('Artex') && attackers.includes('수동 공격'), 'names and labels from the settings');
  assert.ok(attackers.includes('출발지 불명(NAT 변환됨)'));

  const path = ghostWith(page, 'class="center-boxes"');
  assert.equal(count(path, /class="feed-row"/g), 4);
  assert.equal(count(path, /class="layer-row"/g), 4);
  for (const label of ['공격 피드', '계층별 도달', '단위: 로그 건수 · 요청 1건에 경보 여러 개', 'Victim 웹 4xx·5xx (전체)']) assert.ok(path.includes(label), label);
  assert.match(path, /<div class="path-map"><\/div>/, 'the map box takes its height from style.css');
  assert.ok(path.includes('class="map-legend"') && path.includes('주입'), 'the real legend');

  const trend = ghostWith(page, 'style="height:170px"');
  assert.equal(count(trend, /<div class="legend">/g), 1);

  const types = ghostWith(page, 'class="type-list"');
  assert.match(types, /<div class="donut" style="width:130px;height:130px"><\/div>/);
  assert.equal(count(types, /<div> <\/div>/g), 1, 'one row the first time: see the test below');

  const log = ghostWith(page, 'class="event-table"');
  assert.equal(count(log, /<tr>/g), 21, 'the header and 20 rows');
  assert.ok(log.includes('<th>시그니처/요약</th>'), 'the real table, so rows are as tall as real rows');

  const blocks = ghostWith(page, '<table class="compact">');
  assert.equal(count(blocks, /<tr>/g), 11, 'the header and 10 rows');

  ghostWith(page, '<div class="quality">');
});

test('Dashboard, loading: before the filter options arrive the attackers ghost holds two rows', () => {
  const attackers = ghostWith(dashboard(null), 'class="attacker-list"');
  assert.equal(count(attackers, /class="attacker-row"/g), 2);
});

test('the counts in the ghosts are the ones the screen itself uses', () => {
  const page = read('../src/pages/OverviewPage.jsx');
  assert.match(page, /const LOG_ROWS = 20;/);
  assert.match(page, /useData\('\/api\/events', `focus=attack&limit=\$\{LOG_ROWS\}&source=all`\)/);
  assert.match(page, /d\.rows\.slice\(0, FEED_ROWS\)/);
  assert.match(page, /const BLOCK_ROWS = 10;/);
  assert.match(read('../../backend/app/analytics.py'), /^TOP = 10$/m, 'the API lists ten block sources at most');
  assert.match(page, /height=\{TREND_HEIGHT\}/);
  assert.equal(count(page, /size=\{DONUT\}/g), 2);
});

// Second screen check (11-30, 1440 wide): the map's ghost was right (the map box is 340px, 420px from 1600px — 1652px
// since the sidebar of UI stage 2 took 52px of the page's width —, in style.css
// for the ghost and the map alike), but below 1600px the type list sits under its donut and six placeholder rows made the
// right column taller than the map, so the whole row was 64px too tall while loading.
test('the type list ghost never makes its column taller than the map: one row the first time, then the rows last shown', () => {
  const page = read('../src/pages/OverviewPage.jsx'), common = read('../src/style.css');
  assert.match(page, /let typeRows = 1;/);
  assert.match(page, /<Load state=\{threats\} ghost=\{typesGhost\(typeRows\)\}>/);
  assert.match(page, /const slices = typeSlices\(distribution\)[^\n]*\n[^\n]*\n  useEffect\(\(\) => \{ typeRows = slices\.length; \}\);/, 'the list remembers how many rows it showed');
  assert.match(read('../src/lib/consoleCharts.js'), /export function typeSlices\(distribution, maxSlices = 8\)/, 'one to eight rows, by the data');
  assert.ok(!/TYPE_ROWS/.test(page));
  // the panel is the last of the right column, and the last panel of a column stretches to the row's height
  const right = page.slice(page.indexOf('function Right('), page.indexOf('function TypeDonut('));
  assert.match(right, /<Panel title="유형별 분포"[^\n]*\n[^\n]*\n\s*<\/Panel>\n\s*<\/>/);
  assert.match(page, /<div className="col"><Right threats=\{threats\} eventsHref=\{eventsHref\} \/><\/div>\n\s*<\/div>/);
  assert.match(common, /\.col > \.panel:last-child \{ flex: 1; \}/);
  // the map box: one class for the ghost and the map, its height only in style.css
  assert.match(page, /map=\{<div className="path-map" \/>\}/);
  assert.match(common, /\.path-map \{ position: relative; height: 340px;/);
  assert.match(common, /@media \(min-width: 1652px\) \{[^}]*\}[^}]*\}\s*\.path-map \{ height: 420px; \}/);
  assert.ok(!/path-map/.test(rules), 'motion.css writes no height for the map');
});

// ── KPI cards: the same lines before and after the numbers ────────────────────────────────────────────────────────
const KPI = {cards: Object.fromEntries(['attack_attempts', 'ids_detections', 'ips_drop_verdict', 'fw_block', 'active_attacker_ips'].map((key, i) => [key,
  {value: 100 + i, previous: 50, delta: 50 + i, delta_pct: 12.5, basis: '기준', by_layer: {fw: 1, ids: 2, web: 3}}])),
  suricata_actions: [{action: 'Drop', count: 5}, {action: 'wDrop', count: 2}, {action: 'alert', count: 1}], excluded_system_events: 7};
const kpis = (state, excludeSystem = true) => renderToStaticMarkup(createElement(Kpis, {state, excludeSystem}));
const cardsOf = markup => markup.split('<article class="kpi"').slice(1);

test('KPI cards have the same two small lines while loading, after an error and with the numbers — the row never grows', () => {
  const loading = cardsOf(kpis({data: null, error: '', loading: true}));
  const failed = cardsOf(kpis({data: null, error: '조회 실패', loading: false}));
  const loaded = cardsOf(kpis({data: KPI, error: '', loading: false}));
  assert.equal(loading.length, 5);
  for (const cards of [loading, failed, loaded]) for (const card of cards) assert.equal(count(card, /<small/g), 2);
  for (const card of [...loading, ...failed]) {
    assert.match(card, /<strong class="countup">—<\/strong>/);
    assert.match(card, /<small class="delta kpi-hold" aria-hidden="true">직전 기간 대비 \+88\.8%<\/small>/);
  }
  assert.equal(count(loading.join(''), /class="kpi-hold" aria-hidden="true"/g), 3, 'the three lines that depend on the numbers');
  assert.equal(count(loading.join(''), /<small>(Suricata 내부 IPS 경보|공격 관련 이벤트 출발지 · 선택 기간)<\/small>/g), 2, 'the two fixed lines are shown as before');
  assert.ok(!loaded.join('').includes('kpi-hold'), 'nothing is held once the numbers are there');
  assert.match(loaded[0], /<small>계층별 로그 합계 · FW 1 · IPS 2\(공격자 출발\) · 웹 3<\/small><small class="delta up">직전 기간 대비 \+12\.5%<\/small>/);
  assert.match(loaded[3], /<small>제외된 시스템 이벤트 7건<\/small>/);
  assert.match(cardsOf(kpis({data: null, error: ''}, false))[3], /<small class="kpi-hold" aria-hidden="true">시스템 트래픽 포함<\/small>/);
});
