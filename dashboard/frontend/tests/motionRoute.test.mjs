// Console motion, step 2: screen change — entrance, leaving fade, and when neither plays (plan 2026-11-30, sections 4-2, 14-2, 14-3).
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {BOX_SPREAD, BOX_STEP_MIN, CONTENT_ROWS, MOTION, MOTION_VARS, REVEAL_CAP, REVEAL_NAMES, enterDuration, revealOrder, revealStep, routeMotion} from '../src/lib/motion.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const css = read('../src/styles/motion.css');
const rules = css.replace(/\/\*[\s\S]*?\*\//g, '');

let server, menuKey, MENU, AI_MENU, leaveThen, takeLead, useRouteMotion;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  ({menuKey, MENU, AI_MENU} = await server.ssrLoadModule('/src/lib/menu.js'));
  // through Vite like the app: routeLeave imports its neighbours without a file extension
  ({leaveThen, takeLead} = await server.ssrLoadModule('/src/lib/routeLeave.js'));
  ({useRouteMotion} = await server.ssrLoadModule('/src/lib/useRouteMotion.js'));
});
after(() => server.close());

test('the route values in motion.css are the ones lib/motion.js falls back to, within the agreed limits', () => {
  for (const [key, [name, parse]] of Object.entries(MOTION_VARS)) {
    const declared = new RegExp(`${name}:\\s*([^;]+);`).exec(css);
    assert.ok(declared, `${name} is declared in motion.css`);
    assert.deepEqual(parse(declared[1]), MOTION[key], name);
  }
  // staged entrance (2026-12-01, read off the reference stills)
  assert.ok(MOTION.routeExit <= 100, 'the screen being left is gone within 0.1 s');
  assert.equal(MOTION.titleLetter + MOTION.titleSpread, 300, 'the title takes about 0.3 s');
  assert.ok(MOTION.boxItem >= 250 && MOTION.boxItem <= 300, 'a box comes in over 0.25 to 0.3 s');
  assert.ok(BOX_STEP_MIN >= 30 && MOTION.boxStep <= 70, 'boxes are 0.03 to 0.07 s apart');
  assert.ok(MOTION.boxShift <= 8, 'a box travels 8px at most');
  assert.equal(enterDuration(MOTION, true), enterDuration() + MOTION.routeExit);
  assert.equal(enterDuration(), MOTION.boxStart + BOX_SPREAD + MOTION.contentLead + CONTENT_ROWS * MOTION.contentStep + MOTION.contentItem);
  assert.ok(enterDuration(MOTION, true) <= 1000, `the whole is over within a second of the click: ${enterDuration(MOTION, true)} ms`);
  assert.ok(MOTION.routeExit + MOTION.boxStart + BOX_SPREAD + MOTION.boxItem <= 800, 'every box is in by 0.8 s');
});

test('boxes come in left to right and then top to bottom, a step apart; on a screen of many they come closer, and the last ones together', () => {
  // a row of five cards, then three columns of which the middle one is taller, then a full-width box (tops a few px apart in a row)
  const rects = [{top: 400, left: 900}, {top: 100, left: 300}, {top: 102, left: 80}, {top: 400, left: 80}, {top: 398, left: 500}, {top: 900, left: 80}, {top: 100, left: 520}];
  assert.deepEqual(revealOrder(rects), [2, 1, 6, 3, 4, 0, 5]);
  assert.deepEqual(revealOrder([]), []);
  assert.equal(revealStep(1), 0);
  assert.equal(revealStep(4), 50, 'a few boxes: the usual step');
  assert.equal(revealStep(8), 50);
  assert.equal(revealStep(13), 30, 'the Dashboard\'s thirteen: closer');
  assert.equal(revealStep(40), BOX_STEP_MIN);
  assert.equal(REVEAL_CAP, 12, 'from the thirteenth on, boxes share the last place');
  for (const count of [2, 5, 9, 13, 30]) assert.ok(Math.min(count - 1, REVEAL_CAP) * revealStep(count) <= BOX_SPREAD + BOX_STEP_MIN, `count ${count}`);
});

test('the entrance plays on the first console mount and when the menu item changes — and at no other time', () => {
  assert.equal(routeMotion(undefined, '/console', {first: true}), 'enter');
  assert.equal(routeMotion('/console', '/console/web'), 'enter');
  assert.equal(routeMotion('/console', '/console'), null);
  assert.equal(routeMotion('/console/tickets', '/console/tickets'), null);
  assert.equal(routeMotion('/console', '/console/web', {reduced: true}), null);
  assert.equal(routeMotion(undefined, '/console', {first: true, reduced: true}), null);
  assert.equal(routeMotion('/console', '/console/web', {hidden: true}), null);
});

test('a session: 60 s refreshes, filter and period changes, a ticket and its list, back and forward', () => {
  const menu = [...MENU, AI_MENU];
  const keyOf = address => { const {pathname} = new URL(address, 'http://x'); return menuKey(pathname, menu) ?? pathname; };
  // every entry is a render of the layout; the layout hands the hook the key only, never the tick or the query
  const renders = [
    ['/console', 'enter'],                                  // console first mounts
    ['/console', null], ['/console', null],                 // 60 s refresh, refresh button (tick only)
    ['/console?range=24h', null],                           // period change
    ['/console?range=24h&src=192.0.2.10', null],          // filter change
    ['/console/tickets?range=24h', 'enter'],                // menu move
    ['/console/tickets/T-20261130-001', null],              // a ticket of that list: same menu item
    ['/console/tickets', null],                             // back to the list
    ['/console/web', 'enter'],                              // a link inside a screen to another menu's screen
    ['/console/tickets/T-20261130-001', 'enter'],           // browser back across menu items: same rule
    ['/console/tickets', null],                             // browser back inside the menu item
    ['/console/nowhere', 'enter'],                          // an address with no menu item is its own key
    ['/console/ai-candidates', 'enter'],
  ];
  let prev;
  const played = renders.map(([address], i) => {
    const key = keyOf(address), kind = routeMotion(prev, key, {first: i === 0});
    prev = key;
    return kind;
  });
  assert.deepEqual(played, renders.map(([, kind]) => kind));
  assert.equal(played.filter(Boolean).length, 6);
});

test('the layout keys the entrance by menu item only, and writes the state on <main> for the stylesheet and screen checks', () => {
  const layout = read('../src/components/ConsoleLayout.jsx');
  assert.match(layout, /const routeKey = menuKey\(pathname, ROUTE_MENU\) \?\? pathname;/);
  assert.match(layout, /const routeMotion = useRouteMotion\(routeKey\);/);
  assert.match(layout, /<main ref=\{mainEl\} data-route-motion=\{routeMotion\.phase\} data-route-lead=\{routeMotion\.lead \? '' : undefined\}>/);
  assert.match(layout, /<h1 key=\{routeKey\} aria-label=\{titleLetters \? title : undefined\}/, 'a new title element for each menu item');
  const hook = read('../src/lib/useRouteMotion.js');
  assert.match(hook, /routeMotion\(prevKey, key, \{first, reduced: reducedMotion\(\), hidden: tabHidden\(\)\}\)/);
  assert.match(hook, /enterDuration\(cssMotion\(\), now\.lead\)/, 'the state goes back to idle when the entrance is over');
});

test('the first render of the console already says "enter", with no wait for a leaving fade', () => {
  const Probe = () => { const m = useRouteMotion('/console'); return createElement('main', {'data-route-motion': m.phase, 'data-route-lead': m.lead ? '' : undefined}); };
  assert.equal(renderToStaticMarkup(createElement(Probe)), '<main data-route-motion="enter"></main>');
});

test('motion.css: the staged entrance applies only while <main> says "enter": title letters, what stands beside it, boxes by number, then their parts', () => {
  const animated = [...rules.matchAll(/([^{}]+)\{([^{}]*animation:[^{}]*)\}/g)].map(m => [m[1].trim().replace(/\s+/g, ' '), m[2]]).filter(([sel, body]) => sel.includes('data-route-motion') && !body.includes('animation: none'));   // the reduced-motion block switches them off and is checked on its own
  assert.ok(animated.length >= 5);
  for (const [selector] of animated) for (const part of selector.split(/,(?![^()]*\))/)) assert.ok(part.trim().startsWith('main[data-route-motion="enter"]'), part);
  const rule = name => animated.find(([, body]) => body.includes(`animation: ${name} `));
  assert.equal(rule('letter-in')[0], 'main[data-route-motion="enter"] .console-head h1 > span');
  assert.match(rule('letter-in')[1], /var\(--motion-title-letter\) var\(--motion-ease-out\) calc\(var\(--route-lead\) \+ var\(--c, 0\) \/ var\(--n, 1\) \* var\(--motion-title-spread\)\) backwards/);
  assert.match(rule('head-in')[1], /var\(--motion-head-item\) var\(--motion-ease-out\) var\(--route-lead\) backwards/, 'with the title, not after it');
  assert.equal(rule('box-in')[0], 'main[data-route-motion="enter"] [data-reveal]');
  assert.match(rule('box-in')[1], /--box-at: calc\(var\(--route-lead\) \+ var\(--motion-box-start\) \+ var\(--reveal-i, 0\) \* var\(--reveal-step, 0ms\)\); animation: box-in var\(--motion-box-item\) var\(--motion-ease-out\) var\(--box-at\) backwards/);
  assert.match(rule('content-in')[1], /calc\(var\(--box-at\) \+ var\(--motion-content-lead\) \+ var\(--content-j, 0\) \* var\(--motion-content-step\)\) backwards/, 'after its box');
  assert.equal(rule('row-in')[0], 'main[data-route-motion="enter"] :is(.panel, .kpi)[data-reveal] tbody > tr:nth-child(-n+6)', 'a table\'s first six rows; the rest come with the table');
  for (let j = 1; j < CONTENT_ROWS; j += 1) assert.ok(rules.includes(`main[data-route-motion="enter"] :is(.panel, .kpi)[data-reveal] > :nth-child(${j + 1}) { --content-j: ${j}; }`), `part ${j}`);
  assert.ok(rules.includes(`main[data-route-motion="enter"] :is(.panel, .kpi)[data-reveal] > :nth-child(n+${CONTENT_ROWS + 1}) { --content-j: ${CONTENT_ROWS}; }`), 'later parts share the last delay');
  for (const name of REVEAL_NAMES) assert.match(rules, new RegExp(`@keyframes ${name} \\{ from \\{`), name);
  assert.match(rules, /@keyframes box-in \{ from \{ opacity: 0; transform: translateY\(var\(--motion-box-shift\)\); \} \}/, 'a box fades in and rises a little');
  assert.ok(!/\[data-route-motion="idle"\]/.test(rules), 'nothing is styled while idle');
  assert.match(rules, /main\[data-route-motion="enter"\]\[data-route-lead\] \{ --route-lead: var\(--motion-route-exit\); \}/);
});

test('the layout numbers the boxes while the entrance runs, and splits the title into letters only then; no library does it', () => {
  const layout = read('../src/components/ConsoleLayout.jsx');
  assert.match(layout, /const titleLetters = routeMotion\.phase === 'enter' && typeof window !== 'undefined' \? \[\.\.\.title\] : null;/);
  assert.match(layout, /titleLetters\.map\(\(letter, i\) => <span key=\{i\} aria-hidden="true" style=\{\{'--c': i\}\}>\{letter\}<\/span>\) : title\}/, 'read out as one title; plain text at rest');
  assert.match(layout, /useLayoutEffect\(\(\) => \(routeMotion\.phase === 'enter' && mainEl\.current \? watchReveal\(mainEl\.current\) : undefined\), \[routeMotion\.run, routeMotion\.phase\]\);/);
  const reveal = read('../src/lib/reveal.js');
  assert.match(reveal, /if \(child\.matches\('\.console-head, footer'\)\) continue;/, 'the title band and the footer are not boxes');
  assert.match(reveal, /unit\.style\.setProperty\('--reveal-i', String\(Math\.min\(place, REVEAL_CAP\)\)\);/);
  assert.match(reveal, /unit\.removeAttribute\('data-reveal'\);/, 'the numbers come off when the entrance is over');
  const pkg = JSON.parse(read('../package.json'));
  assert.deepEqual(Object.keys(pkg.dependencies).sort(), ['@fontsource/noto-sans-kr', '@fontsource/roboto-mono', 'd3-geo', 'lucide-react', 'react', 'react-dom', 'recharts', 'topojson-client', 'world-atlas'], 'no animation library was added');
});

test('motion.css: only transform and opacity move, and nothing is added to style.css', () => {
  const exceptions = [];
  for (const [, name, body] of rules.matchAll(/@keyframes ([\w-]+) \{((?:[^{}]*\{[^{}]*\})*)[^{}]*\}/g)) {
    const props = [...body.matchAll(/([\w-]+):/g)].map(m => m[1]);
    if (props.every(p => p === 'opacity' || p === 'transform')) continue;
    exceptions.push(`${name}: ${props.join(', ')}`);
  }
  // the entry cover (a gradient radius, decision D11) was the one exception until it was taken out on 2026-12-01
  assert.deepEqual(exceptions, []);
  assert.ok(!/@property|enter-fx|--enter-/.test(css), 'nothing of the entry cover is left');
  // one CSS transition, and it is the one property here that is neither transform nor opacity: the page's left edge
  // beside the sidebar (2026-12-01). Reduced motion takes it away.
  assert.deepEqual(rules.match(/[^{}]*\{[^{}]*transition\s*:[^{}]*\}/g).map(rule => rule.trim()),
    ['.console { transition: padding-left var(--motion-nav-push) var(--motion-ease-out); }', '.console { transition: none; }']);
  const common = read('../src/style.css');
  for (const word of ['route-motion', 'route-leaving', 'view-transition']) assert.ok(!common.includes(word), `style.css: ${word}`);
});

test('motion.css: the leaving fade takes <main> only; top bar, sidebar and toasts are lifted out live, with no old copy', () => {
  const named = [...rules.matchAll(/([^{}]+)\{ view-transition-name: ([\w-]+); \}/g)].map(m => [m[1].trim(), m[2]]);
  assert.deepEqual(named, [
    ['html[data-route-leaving]', 'none'],
    ['html[data-route-leaving] .console > main', 'route-main'],
    ['html[data-route-leaving] .topbar', 'route-topbar'],
    ['html[data-route-leaving] .sidebar', 'route-nav'],
    ['html[data-route-leaving] .console > .toast', 'route-toast'],
    ['html[data-route-leaving] .alert-toasts', 'route-alerts'],
  ]);
  assert.match(rules, /::view-transition-old\(route-main\) \{ animation: route-out var\(--motion-route-exit\) var\(--motion-ease-in\) both;/);
  assert.match(rules, /::view-transition-new\(route-main\) \{ animation: route-hold var\(--motion-route-exit\) step-end both;/);
  assert.match(rules, /::view-transition-old\(route-topbar\), ::view-transition-old\(route-toast\), ::view-transition-old\(route-alerts\) \{ display: none; \}/);
  assert.match(rules, /::view-transition-new\(route-topbar\), ::view-transition-new\(route-toast\), ::view-transition-new\(route-alerts\) \{ animation: none;/);
  assert.match(rules, /::view-transition-group\(route-main\), [^{]*\{ animation: none; \}/);
  assert.match(rules, /::view-transition \{ pointer-events: none; \}/, 'the fade does not take clicks');
  // the sidebar (UI stage 2): the same treatment in rules of its own
  assert.match(rules, /::view-transition-group\(route-nav\) \{ animation: none; \}\s*::view-transition-old\(route-nav\) \{ display: none; \}\s*::view-transition-new\(route-nav\) \{ animation: none; mix-blend-mode: normal; \}/);
});

test('motion.css: reduced motion switches every rule off', () => {
  const block = /@media \(prefers-reduced-motion: reduce\) \{([\s\S]*)\}\s*$/.exec(rules)[1];
  assert.match(block, /main\[data-route-motion\] \.console-head \*, main\[data-route-motion\] \[data-reveal\], main\[data-route-motion\] \[data-reveal\] > \*, main\[data-route-motion\] \[data-reveal\] tr \{ animation: none !important; \}/);
  assert.match(block, /::view-transition-group\(\*\), ::view-transition-old\(\*\), ::view-transition-new\(\*\) \{ animation: none !important; \}/);
});

// ── leaving fade: lib/routeLeave with a stand-in browser ──────────────────────────────────────────────────────────
function fakeBrowser({api = 'calls', on = true, reduced = false, hidden = false, modal = false} = {}) {
  const root = {dataset: {}};
  const log = {started: 0, busy: 0, released: 0, timers: [], cancelled: [], settle: null, callback: null};
  const doc = {documentElement: root, querySelector: selector => (modal && selector === '.modal-backdrop' ? {} : null)};
  if (api !== 'none') {
    doc.startViewTransition = callback => {
      log.started += 1;
      if (api === 'throws') throw new Error('refused');
      log.callback = callback;
      if (api === 'calls') callback();
      let settle;
      const finished = new Promise(resolve => { settle = resolve; });
      log.settle = settle;
      return {finished, ready: Promise.resolve()};
    };
  }
  let clock = 1000;
  const env = {
    doc, on: () => on, reduced: () => reduced, hidden: () => hidden,
    now: () => (clock += 7),
    sync: fn => fn(),
    later: fn => log.timers.push(fn) - 1,
    cancel: id => log.cancelled.push(id),
    busy: () => { log.busy += 1; return () => { log.released += 1; }; },
  };
  return {env, root, log};
}
const mover = () => { const m = {count: 0, lead: null, go: () => { m.count += 1; m.lead = takeLead(); }}; return m; };

test('leaving fade off: no API, switched off, reduced motion, hidden tab, open modal — the move happens at once, once', () => {
  for (const options of [{api: 'none'}, {on: false}, {reduced: true}, {hidden: true}, {modal: true}]) {
    const {env, root, log} = fakeBrowser(options), m = mover();
    assert.equal(leaveThen(m.go, env), 'now', JSON.stringify(options));
    assert.equal(m.count, 1);
    assert.equal(m.lead, false, 'no fade, so the entrance does not wait');
    assert.equal(log.started, 0);
    assert.deepEqual(root.dataset, {});
    assert.equal(log.timers.length, 0);
  }
});

test('leaving fade on: the move runs once inside the transition, marked so that the entrance waits; the mark and the busy flag are cleared when it is over', async () => {
  const {env, root, log} = fakeBrowser(), m = mover();
  assert.equal(leaveThen(m.go, env), 'fade');
  assert.equal(m.count, 1);
  assert.equal(m.lead, true);
  assert.equal(takeLead(), false, 'the lead mark does not outlive the move');
  assert.equal(root.dataset.routeLeaving, '');
  assert.equal(log.busy, 1);
  log.settle();
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(!('routeLeaving' in root.dataset));
  assert.equal(log.released, 1);
  assert.deepEqual(log.cancelled, [0], 'the watchdog is cancelled');
  assert.match(root.dataset.routeLeaveMs, /^\d+\/\d+$/, 'click → move / click → fade over, for the screen check');
  log.timers[0]();                                   // a late watchdog does not move twice
  assert.equal(m.count, 1);
});

test('the move always happens: the API throws, or never calls back', async () => {
  const thrown = fakeBrowser({api: 'throws'}), a = mover();
  assert.equal(leaveThen(a.go, thrown.env), 'now');
  assert.equal(a.count, 1);
  assert.ok(!('routeLeaving' in thrown.root.dataset));
  assert.equal(thrown.log.released, 1);

  const silent = fakeBrowser({api: 'silent'}), b = mover();
  assert.equal(leaveThen(b.go, silent.env), 'fade');
  assert.equal(b.count, 0);
  silent.log.timers[0]();                            // the watchdog
  assert.equal(b.count, 1);
  assert.equal(b.lead, false);
  silent.log.callback();                             // the transition wakes up late: no second move, no lead
  assert.equal(b.count, 1);
  assert.equal(takeLead(), false);
  silent.log.settle();
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(!('routeLeaving' in silent.root.dataset));
});

test('a move that fails inside the transition leaves no mark behind and is not tried twice', () => {
  const {env, root, log} = fakeBrowser();
  let tries = 0;
  leaveThen(() => { tries += 1; throw new Error('navigation failed'); }, env);
  assert.equal(tries, 1);
  assert.equal(takeLead(), false);
  assert.ok(!('routeLeaving' in root.dataset));
  assert.equal(log.released, 1);
});

test('the menu fades only on a plain click to another item; Link, router and the page files are not changed for it', () => {
  const bar = read('../src/components/Sidebar.jsx');
  assert.match(bar, /if \(path === currentKey \|\| e\.defaultPrevented \|\| e\.button !== 0 \|\| e\.metaKey \|\| e\.ctrlKey \|\| e\.shiftKey \|\| e\.altKey\) return;/);
  assert.match(bar, /leaveThen\(\(\) => navigate\(path \+ query\)\);/);
  assert.ok(!read('../src/components/Link.jsx').includes('leaveThen'));
  assert.ok(!read('../src/lib/router.js').includes('ViewTransition'));
  const leave = read('../src/lib/routeLeave.js');
  assert.match(leave, /cssMotion\(\)\.routeLeave !== 0/, 'one value switches the fade off');
  assert.match(leave, /doc\.querySelector\('\.modal-backdrop'\)/);
});
