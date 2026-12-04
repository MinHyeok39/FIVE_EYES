// Console shell (UI stage 2, 2026-12-01): the menu as a sidebar at the left edge — a rail of icons that opens over the
// page and can be pinned in a wide window — and the bar above the page with the path and the tools.
// The selection mark's motion is in tests/motionMenu.test.mjs.
import assert from 'node:assert/strict';
import {after, before, test} from 'node:test';
import {readFileSync} from 'node:fs';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {AI_MENU, MENU, MENU_GROUPS, NAV_CLOSED, NAV_HOVER_CLOSE_MS, NAV_HOVER_OPEN_MS, NAV_PIN_MIN, NAV_PUSH_MIN, crumbsOf, menuGroups, navMode, navStep} from '../src/lib/menu.js';
import {MOTION} from '../src/lib/motion.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const shell = read('../src/styles/shell.css');
const rules = shell.replace(/\/\*[\s\S]*?\*\//g, '');
const motion = read('../src/styles/motion.css').replace(/\/\*[\s\S]*?\*\//g, '');

let server, Sidebar, TopBar, ConsoleLayout, ConsoleContext;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  Sidebar = (await server.ssrLoadModule('/src/components/Sidebar.jsx')).default;
  TopBar = (await server.ssrLoadModule('/src/components/TopBar.jsx')).default;
  ConsoleLayout = (await server.ssrLoadModule('/src/components/ConsoleLayout.jsx')).default;
  ConsoleContext = (await server.ssrLoadModule('/src/lib/console.js')).ConsoleContext;
});
after(() => server.close());

// React writes a preload hint for the logo in front of the markup; it is not part of the screen
const screen = element => renderToStaticMarkup(element).replace(/^(<link rel="preload"[^>]*\/>)+/, '');
const side = props => screen(createElement(Sidebar, {pathname: '/console', query: '', ...props}));
const bar = props => screen(createElement(ConsoleContext.Provider, {value: {auth: 'x', search: ''}},
  createElement(TopBar, {pathname: '/console', query: '', status: 'live', username: 'analyst', onLogout: () => {}, ...props})));
const text = html => html.replace(/<[^>]*>/g, '');

test('the menu in groups: every item in one group, in the menu\'s order; 개선 only when its menu item is there', () => {
  const titles = menu => menuGroups(menu).map(g => `${g.title}: ${g.items.map(([, label]) => label).join(', ')}`);
  assert.deepEqual(titles(MENU), ['현황: Dashboard', '분석: 공격자, 탐지, 방화벽, 웹, 이벤트', '단말: 단말 탐지(MDR)', '대응: 티켓, CERT 이관']);
  assert.deepEqual(titles([...MENU, AI_MENU]).at(-1), '개선: 탐지 개선 후보');
  const grouped = MENU_GROUPS.flatMap(([, paths]) => paths);
  assert.deepEqual(grouped, [...MENU, AI_MENU].map(([path]) => path), 'the groups hold the whole menu once, in its order');
});

test('the top bar\'s path is the group and the menu name of the screen; a ticket\'s detail belongs to 티켓', () => {
  assert.deepEqual(crumbsOf('/console'), {group: '현황', label: 'Dashboard'});
  assert.deepEqual(crumbsOf('/console/events'), {group: '분석', label: '이벤트'});
  assert.deepEqual(crumbsOf('/console/tickets/T-20261201-001'), {group: '대응', label: '티켓'});
  assert.deepEqual(crumbsOf('/console/escalations'), {group: '대응', label: 'CERT 이관'});
  assert.equal(crumbsOf(AI_MENU[0]), null, 'no path for a screen whose menu item is off');
  assert.deepEqual(crumbsOf(AI_MENU[0], [...MENU, AI_MENU]), {group: '개선', label: '탐지 개선 후보'});
  assert.equal(crumbsOf('/console/nowhere'), null);
});

test('opening and folding: the pointer, the keyboard and the logo each open it; what opened it decides what closes it', () => {
  const run = (...events) => events.reduce(navStep, NAV_CLOSED);
  assert.deepEqual(run('hover-in'), {open: true, by: 'hover'});
  assert.deepEqual(run('hover-in', 'hover-out'), NAV_CLOSED);
  assert.deepEqual(run('focus-in'), {open: true, by: 'focus'});
  assert.deepEqual(run('focus-in', 'hover-in', 'hover-out'), {open: true, by: 'focus'}, 'the pointer passing over does not close what the keyboard opened');
  assert.deepEqual(run('focus-in', 'focus-out'), NAV_CLOSED);
  assert.deepEqual(run('toggle'), {open: true, by: 'press'});
  assert.deepEqual(run('toggle', 'toggle'), NAV_CLOSED);
  assert.deepEqual(run('toggle', 'hover-out', 'focus-out'), {open: true, by: 'press'});
  // moving to another screen closes only what the logo opened: the pointer or the focus is still on the menu otherwise
  assert.deepEqual(run('toggle', 'navigate'), NAV_CLOSED);
  assert.deepEqual(run('hover-in', 'navigate'), {open: true, by: 'hover'});
  assert.deepEqual(run('focus-in', 'navigate'), {open: true, by: 'focus'});
  for (const how of ['hover-in', 'focus-in', 'toggle']) for (const end of ['escape', 'outside']) assert.deepEqual(run(how, end), NAV_CLOSED, `${how} then ${end}`);
  assert.equal(run('hover-out', 'focus-out', 'escape', 'outside', 'navigate', 'something else'), NAV_CLOSED, 'nothing to do while folded');
  // the page makes room for an open sidebar, so the pointer has to rest on it for 0.15 s; folding waits as it did
  assert.deepEqual([NAV_HOVER_OPEN_MS, NAV_HOVER_CLOSE_MS], [150, 200]);
});

test('what the sidebar shows: pinned only where the window allows it, else open or the rail', () => {
  assert.equal(navMode({}), 'rail');
  assert.equal(navMode({open: true}), 'open');
  assert.equal(navMode({pinned: true, canPin: true}), 'pinned');
  assert.equal(navMode({pinned: true, canPin: true, open: true}), 'pinned');
  assert.equal(navMode({pinned: true, canPin: false}), 'rail', 'a stored pin is ignored in a narrow window');
  assert.equal(navMode({pinned: true, canPin: false, open: true}), 'open');
  assert.equal(NAV_PIN_MIN, 1828);
});

test('Sidebar, folded: the logo button, the groups with an icon and the name for every item, the mark and the pin', () => {
  const html = side();
  assert.match(html, /^<aside class="sidebar" data-nav="rail">/);
  assert.match(html, /<button type="button" class="sidebar-brand" aria-expanded="false" aria-controls="sidebar-menu" aria-label="메뉴 펼치기">/);
  assert.match(html, /<nav id="sidebar-menu" aria-label="관제 메뉴">/);
  assert.deepEqual([...html.matchAll(/<div class="nav-group" role="group" aria-label="([^"]*)">/g)].map(m => m[1]), ['현황', '분석', '단말', '대응']);
  const items = [...html.matchAll(/<a href="([^"]*)" class="nav-item"[^>]*>(.*?)<\/a>/gs)];
  assert.deepEqual(items.map(m => m[1]), MENU.map(([path]) => path));
  for (const [, path, inner] of items) {
    assert.equal(inner.match(/<svg/g).length, 1, `${path}: one icon`);
    assert.match(inner, /^<svg[^>]*aria-hidden="true"/, `${path}: the icon is decoration`);
    assert.ok(!/[\u{1F300}-\u{1FAFF}☀-➿]/u.test(inner), `${path}: a line icon, not an emoji`);
  }
  // the names are in the page while folded too: a link reads the same either way
  assert.deepEqual(items.map(m => text(m[2])), MENU.map(([, label]) => label));
  assert.equal(new Set(items.map(m => /class="lucide ([^"]*)"/.exec(m[2])[1])).size, MENU.length, 'no two items share an icon');
  assert.ok(!/menu-count|nav-dot/.test(html), 'no count, no dot');
  // 12/4: 고정 버튼은 맨 아래 줄이 아니라 로고 줄 오른쪽의 작은 아이콘 버튼이다(이름은 툴팁·aria-label). 접힌 상태에서는 CSS가 숨긴다.
  assert.match(html, /^<aside[^>]*><div class="sidebar-head"><button type="button" class="sidebar-brand"[^>]*>.*?<\/button><button type="button" class="nav-pin" aria-pressed="false" aria-label="펼친 채 고정" title="펼친 채 고정"><svg[^>]*aria-hidden="true"/s);
  assert.ok(!html.includes('<span class="nav-more">펼친 채 고정</span>'));
  assert.match(side({aiMenu: true}), /<div class="nav-group" role="group" aria-label="개선">.*?<a href="\/console\/ai-candidates" class="nav-item">/s);
});

test('Sidebar: open counts show as a dot on the icon and as the number with the names; none at zero', () => {
  const html = side({openTickets: 3, escalationsWaiting: 12});
  const item = path => new RegExp(`<a href="${path}" class="nav-item"[^>]*>(.*?)</a>`, 's').exec(html)[1];
  assert.match(item('/console/tickets'), /<span class="nav-label nav-more">티켓<\/span><span class="menu-count mono nav-more" title="열린 티켓 3건">3<\/span><i class="nav-dot" aria-hidden="true"><\/i>$/);
  assert.match(item('/console/escalations'), /<span class="menu-count mono nav-more" title="회신 대기 12건">12<\/span><i class="nav-dot" aria-hidden="true"><\/i>$/);
  assert.equal(html.match(/nav-dot/g).length, 2, 'only the two items that count');
  assert.ok(!/nav-dot|menu-count/.test(side({openTickets: 0, escalationsWaiting: 0})));
  // the dot is for the rail and the number for the open sidebar
  assert.match(rules, /\.sidebar\[data-nav="open"\] \.nav-dot, \.sidebar\[data-nav="pinned"\] \.nav-dot \{ display: none; \}/);
});

test('Sidebar, pinned: only where the layout says the window allows it', () => {
  const pinned = side({pin: {pinned: true, canPin: true, toggle: () => {}}});
  assert.match(pinned, /^<aside class="sidebar" data-nav="pinned">/);
  assert.match(pinned, /class="sidebar-brand" aria-expanded="true" aria-controls="sidebar-menu" aria-label="메뉴 접기"/);
  assert.match(pinned, /<button type="button" class="nav-pin" aria-pressed="true" aria-label="고정 해제" title="고정 해제">/);  // 12/4: 로고 줄의 아이콘 버튼
  const narrow = side({pin: {pinned: true, canPin: false, toggle: () => {}}});
  assert.match(narrow, /^<aside class="sidebar" data-nav="rail">/);
  assert.match(narrow, /<button type="button" class="nav-pin" aria-pressed="false" aria-label="펼친 채 고정" title="펼친 채 고정">/);
});

test('TopBar: the path on the left and the tools it always had on the right; the menu and the logo are not in it', () => {
  const html = bar({pathname: '/console/tickets/T-1'});
  assert.match(html, /^<header class="topbar"><div class="topbar-bar"><p class="crumbs"><span>대응<\/span><i aria-hidden="true">›<\/i><b>티켓<\/b><\/p><div class="topbar-right">/);
  assert.ok(!/<nav|<img|sidebar|menu-indicator/.test(html));
  const tools = /<div class="topbar-right">(.*)<\/div><\/div><\/header>$/s.exec(html)[1];
  // 12/4 상단 바 개편: SIEM 상태 배지는 빠지고(사이드바 줄, 끊겼을 때만 바에 빨간 칩), 로그아웃은 계정 메뉴(AN analyst ▾) 안이다.
  assert.match(tools, /^<a href="\/intro" class="world-link">.*?World view<\/a><div class="alert-bell">/s);
  assert.ok(!tools.includes('class="status ') && !tools.includes('로그아웃'));
  assert.match(tools, /<div class="pop-anchor account"><button type="button" class="user" aria-expanded="false" aria-haspopup="menu" title="계정"><span class="avatar">AN<\/span>analyst ▾<\/button><\/div>$/s);
  assert.match(bar({pathname: '/console/nowhere'}), /<p class="crumbs"><\/p>/, 'no path for an address with no menu item');
  assert.match(bar({pathname: AI_MENU[0], aiMenu: true}), /<span>개선<\/span><i aria-hidden="true">›<\/i><b>탐지 개선 후보<\/b>/);
  assert.match(bar({pathname: AI_MENU[0]}), /<p class="crumbs"><\/p>/);
});

test('the layout: sidebar, top bar and the page, in that order; the page says "pinned" only when it is', () => {
  const html = screen(createElement(ConsoleLayout, {auth: 'x', username: 'analyst', pathname: '/console/firewall', search: '', onLogout: () => {}}));
  assert.match(html, /^<div class="console"><aside class="sidebar" data-nav="rail">.*?<\/aside><header class="topbar">.*?<\/header><main data-route-motion="enter">/s);
  assert.equal(html.match(/<nav/g).length, 1, 'one menu');
  assert.match(html, /<a href="\/console\/firewall" class="nav-item" aria-current="page">/);
  assert.match(html, /<p class="crumbs"><span>분석<\/span><i aria-hidden="true">›<\/i><b>방화벽<\/b><\/p>/);
  assert.match(html, /<h1>방화벽<\/h1>/, 'the screen\'s own title row is what it was');
  const layout = read('../src/components/ConsoleLayout.jsx');
  assert.match(layout, /<div className="console" data-nav=\{navPin\.pinned && navPin\.canPin \? 'pinned' : undefined\}>/);
  assert.match(layout, /const navPin = useNavPin\(\);/);
});

test('shell.css: the rail, the open plate and the room an open or pinned sidebar takes; the top band keeps its 64px', () => {
  assert.match(rules, /\.console \{ --nav-rail: 56px; --nav-open: 232px; --nav-edge: 12px; padding-left: calc\(var\(--nav-rail\) \+ 2 \* var\(--nav-edge\)\); \}/);
  assert.match(rules, /\.console\[data-nav="pinned"\] \{ padding-left: calc\(var\(--nav-open\) \+ 2 \* var\(--nav-edge\)\); \}/);
  // open pushes the page as pinned does (2026-12-01), read from the sidebar's own state, but only in a window where five
  // KPI cards still fit in a row beside the open sidebar; narrower, the plate lies over the page as it did, with its shadow
  assert.equal(NAV_PUSH_MIN, 1415);
  assert.equal(NAV_PUSH_MIN, 5 * 212 + 4 * 14 + (232 + 2 * 12) + 28 + 15, 'five cards and four gaps, the open sidebar with its edges, the right gutter, a scrollbar');
  const wide = new RegExp(`@media \\(min-width: ${NAV_PUSH_MIN}px\\) \\{\\s*\\.console:has\\(> \\.sidebar\\[data-nav="open"\\]\\) \\{ padding-left: calc\\(var\\(--nav-open\\) \\+ 2 \\* var\\(--nav-edge\\)\\); \\}\\s*\\.sidebar\\[data-nav="open"\\]::before \\{ box-shadow: none; \\}\\s*\\}`);
  assert.match(rules, wide);
  assert.equal(rules.match(/padding-left: calc\(var\(--nav-open\) \+ 2 \* var\(--nav-edge\)\);/g).length, 2, 'the same padding in both rules');
  assert.equal(rules.match(/:has\(/g).length, 1, 'outside that width nothing moves the page for an open sidebar');
  assert.ok(rules.indexOf('.sidebar[data-nav="open"]::before { box-shadow: 8px 0 24px #000c; }') > 0, 'over the page, the plate has the shadow it had');
  assert.ok(rules.indexOf('.sidebar[data-nav="open"]::before { box-shadow: 8px 0 24px #000c; }') < rules.search(wide), 'and the wide window\'s rule comes after it');
  assert.ok(!/data-nav="rail"\]\)? \{[^}]*padding-left/.test(rules), 'folded, the page keeps the rail\'s padding');
  assert.match(rules, /\.console > main \{ padding-left: 0; \}/);
  const top = /\.topbar \{([^}]*)\}/.exec(rules)[1];
  assert.match(top, /position: sticky; top: 0; z-index: 5; height: 64px;/);
  assert.match(read('../src/style.css'), /\.console-head \{ position: sticky; top: 64px;/, 'the title row still sticks under a 64px band');
  const plate = /\.sidebar \{([^}]*)\}/.exec(rules)[1];
  assert.match(plate, /position: fixed; top: var\(--nav-edge\); bottom: var\(--nav-edge\); left: var\(--nav-edge\); z-index: 6;/);
  assert.match(plate, /width: var\(--nav-rail\);/);
  assert.match(/\.sidebar::before \{([^}]*)\}/.exec(rules)[1], /width: var\(--nav-open\);[^}]*opacity: 0; pointer-events: none;/);
  assert.ok(!/box-shadow/.test(/\.sidebar::before \{([^}]*)\}/.exec(rules)[1]), 'a pinned plate lies beside the page: no shadow of its own');
  assert.deepEqual(rules.match(/[^{}]*\{[^{}]*box-shadow[^{}]*\}/g).map(rule => rule.trim().replace(/ \{.*$/s, '')),
    ['.sidebar[data-nav="open"]::before', '.sidebar[data-nav="open"]::before', '.nav-item[aria-current=page]']);
  assert.match(rules, /\.sidebar\[data-nav="open"\]::before, \.sidebar\[data-nav="pinned"\]::before \{ opacity: 1; pointer-events: auto; \}/);
  assert.match(rules, /\.sidebar\[data-nav="open"\] > \*, \.sidebar\[data-nav="pinned"\] > \* \{ width: calc\(var\(--nav-open\) - 2px\); \}/);
  // above the top band and the title row, below every modal, toast and the entry cover
  const layers = file => [...read(file).matchAll(/z-index:\s*(\d+)/g)].map(m => Number(m[1]));
  assert.ok(Math.max(...layers('../src/styles/shell.css')) === 6);
  assert.ok(layers('../src/style.css').filter(z => z >= 10).length >= 5, 'modals and toasts are at 10 and above');
  // the pin shows from the width lib/menu allows it at
  assert.match(rules, new RegExp(`\\.nav-pin \\{ display: none; \\}\\s*@media \\(min-width: ${NAV_PIN_MIN}px\\) \\{`));
});

test('shell.css: the colors the console already has, no blur, and nothing animated here', () => {
  assert.ok(!/blur|backdrop-filter|filter\s*:/.test(rules));
  assert.ok(!/animation|transition|@keyframes/.test(rules), 'what moves is in motion.css');
  const colours = new Set(rules.match(/#[0-9a-f]{3,8}\b|rgba?\([^)]*\)/gi));
  assert.deepEqual([...colours].sort(), ['#000c'], 'only the shadow is a plain value; the grounds are tokens since 2026-12-01');
  for (const token of ['--accent', '--btn-bg', '--panel-border', '--panel-bg', '--text-1', '--text-2', '--sep', '--console-ground', '--surface']) assert.ok(rules.includes(`var(${token})`), token);
  assert.ok(!/font-family|@font-face|@import/.test(rules), 'no new font');
});

test('motion.css: the page\'s left edge moves over in 0.18 s when the sidebar opens or folds; not at all with reduced motion', () => {
  assert.equal(MOTION.navPush, 180);
  assert.match(motion, /--motion-nav-push: 180ms;/);
  assert.match(motion, /\n\.console \{ transition: padding-left var\(--motion-nav-push\) var\(--motion-ease-out\); \}/);
  const reduced = /@media \(prefers-reduced-motion: reduce\) \{([\s\S]*)\}\s*$/.exec(motion)[1];
  assert.match(reduced, /\.console \{ transition: none; \}/);
  // the layout's own attribute is still only the pin: opening and folding the sidebar renders nothing of the page again
  assert.match(read('../src/components/ConsoleLayout.jsx'), /<div className="console" data-nav=\{navPin\.pinned && navPin\.canPin \? 'pinned' : undefined\}>/);
});

test('motion.css: the open plate and the names come up with opacity and a 6px slide, once; a pinned sidebar and reduced motion do not play it', () => {
  assert.equal(MOTION.navOpen, 160);
  assert.match(motion, /\.sidebar\[data-nav="open"\]::before, \.sidebar\[data-nav="open"\] \.nav-more \{ animation: nav-in var\(--motion-nav-open\) var\(--motion-ease-out\); \}/);
  assert.match(motion, /@keyframes nav-in \{ from \{ opacity: 0; transform: translateX\(-6px\); \} \}/);
  assert.ok(!/data-nav="pinned"[^{]*\{[^}]*animation/.test(motion));
  const reduced = /@media \(prefers-reduced-motion: reduce\) \{([\s\S]*)\}\s*$/.exec(motion)[1];
  assert.match(reduced, /\.sidebar::before, \.sidebar \.nav-more \{ animation: none !important; \}/);
});

test('the pin is remembered in the browser where that is allowed, and works without it', () => {
  const hook = read('../src/lib/useNav.js');
  assert.match(hook, /const PIN_KEY = 'fe\.nav\.pinned';/);
  assert.equal(hook.match(/localStorage/g).length, 3);
  for (const [, body] of hook.matchAll(/function (?:readPin|writePin)\([^)]*\) \{([\s\S]*?)\n\}/g)) assert.match(body, /try \{[\s\S]*localStorage[\s\S]*\} catch/, 'every storage access is guarded');
  assert.match(hook, /window\.matchMedia\(`\(min-width: \$\{NAV_PIN_MIN\}px\)`\)/);
  assert.match(hook, /if \(e\.target\.matches\?\.\(':focus-visible'\)\) send\('focus-in'\);/, 'only focus the keyboard brought opens it');
  assert.match(hook, /if \(e\.pointerType !== 'touch'\) later\('hover-in', NAV_HOVER_OPEN_MS\);/);
  // one timer for both: the pointer leaving before the wait is over takes the pending opening away
  assert.match(hook, /const later = \(event, ms\) => \{\n    clearTimeout\(timer\.current\);\n    timer\.current = setTimeout\(\(\) => send\(event\), ms\);\n  \};/);
  assert.match(hook, /if \(e\.pointerType !== 'touch'\) later\('hover-out', NAV_HOVER_CLOSE_MS\);/);
  assert.equal(hook.match(/setTimeout/g).length, 1);
  // the keyboard and the logo do not wait
  assert.match(hook, /send\('focus-in'\);/);
  assert.match(hook, /const toggle = \(\) => \{\n    clearTimeout\(timer\.current\);\n    send\('toggle'\);\n  \};/);
});

test('the page beside the rail is 52px narrower, so the console\'s layout widths moved up by 52px; the intro keeps its own', () => {
  const css = read('../src/style.css');
  const intro = css.slice(css.indexOf('/* Intro (P7-1)'), css.indexOf('/* Tickets */'));
  const consoleCss = css.replace(intro, '');
  const widths = text => [...text.matchAll(/@media \((max|min)-width: (\d+)px\)/g)].map(m => `${m[1]} ${m[2]}`);
  // 900, 1100 (twice), 1180, 1379, 1439, 1599 and 1600 before the sidebar: each plus 52
  // 12/3 배치 개편: Dashboard의 2열 기준(max 1431)이 하나 생기고, 3열 배치의 넓은 화면 규칙(min 1652)과 유형 목록의
  // 좁은 화면 규칙(max 1651)이 없어졌다. 앞 목록: max 1152, max 1431, max 1152, max 952, max 1491, max 1232, min 1652, max 1651.
  assert.deepEqual(widths(consoleCss), ['max 1152', 'max 1431', 'max 1431', 'max 1152', 'max 952', 'max 1491', 'max 1232']);
  assert.deepEqual(widths(shell), ['max 1152', `min ${NAV_PUSH_MIN}`, `min ${NAV_PIN_MIN}`]);
  const rail = 56 + 2 * 12, gutter = 28;
  assert.equal(rail - gutter, 52, 'what the rail takes from the page: 80px on the left where the gutter was 28px');
  // the intro block is not the console's: its three size steps are what they were
  assert.deepEqual([...intro.matchAll(/@media ([^{]+) \{/g)].map(m => m[1]).filter(q => /width|height/.test(q)),
    ['(max-width: 1500px) and (max-height: 860px), (max-width: 1340px)', '(min-width: 1800px) and (min-height: 1000px)', '(max-width: 1100px), (max-height: 679px)']);
  // a pinned sidebar takes another 176px: it is allowed from the width at which the page beside it still has its widest layout
  assert.equal(NAV_PIN_MIN, 1652 + (232 - 56));
  // 공격 결과 is hidden up to 1491px: the ticket table then shows it at the page width it had at 1440px before the sidebar
  assert.match(css, /@media \(max-width: 1491px\) \{ \.ticket-table \.col-attack \{ display: none; \} \}/);
});

test('the KPI cards share one row equally, however many there are', () => {
  // 12/3 수치 칸 개편: 앞에는 다섯 칸이 최소 212px씩(auto-fit) 한 줄에 들어가는지를 보았다. 이제 칸 수만큼 줄을 똑같이 나눈다.
  // 12/4 수치 칸 개편: 칸은 늘 넷이라 줄을 넷으로 나눈다(--kpi-n 없음). 오른쪽 열이 600px보다 좁으면 두 줄 두 칸.
  const css = read('../src/style.css');
  assert.match(css, /^\.kpis \{ display: grid; grid-template-columns: repeat\(4, minmax\(0, 1fr\)\); gap: 8px; \}$/m);
  assert.match(css, /^@container dash-side \(width < 600px\) \{ \.kpis \{ grid-template-columns: repeat\(2, minmax\(0, 1fr\)\); \} \}$/m);
  assert.ok(!css.includes('auto-fit, minmax(212px') && !css.includes('--kpi-n'));
  assert.match(read('../src/pages/OverviewPage.jsx'), /<section className="kpis" aria-label="핵심 지표">/);
});
