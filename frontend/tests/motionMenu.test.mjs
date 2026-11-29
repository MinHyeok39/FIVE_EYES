// Console motion, step 1: the top menu's selection mark (plan 2026-11-30, sections 4-1 and 14-3).
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {MOTION, MOTION_VARS, bezier, indicatorBox, indicatorKeyframes, indicatorStep, indicatorTransform, parseBezier, parseMs} from '../src/lib/motion.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const css = read('../src/styles/motion.css');

let server, TopBar, menuKey, MENU, AI_MENU, ConsoleContext;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  const bar = await server.ssrLoadModule('/src/components/TopBar.jsx');
  TopBar = bar.default; menuKey = bar.menuKey; MENU = bar.MENU; AI_MENU = bar.AI_MENU;
  ConsoleContext = (await server.ssrLoadModule('/src/lib/console.js')).ConsoleContext;
});
after(() => server.close());

const markup = (pathname, aiMenu) => renderToStaticMarkup(createElement(ConsoleContext.Provider, {value: {auth: 'x', search: ''}},
  createElement(TopBar, {pathname, query: '', status: 'live', username: 'analyst', onLogout: () => {}, aiMenu})));
const navOf = html => /<nav[^>]*>.*?<\/nav>/s.exec(html)[0];
// translate(Xpx, Ypx) scaleX(W) → the mark's left edge, right edge and bottom line
const edges = frame => {
  const [, x, y, w] = /^translate\((-?[\d.]+)px, (-?[\d.]+)px\) scaleX\(([\d.]+)\)$/.exec(frame.transform).map(Number);
  return {left: x, right: x + w, width: w, y};
};

test('the durations and the curve in motion.css are the ones lib/motion.js falls back to', () => {
  for (const [key, [name, parse]] of Object.entries(MOTION_VARS)) {
    const declared = new RegExp(`${name}:\\s*([^;]+);`).exec(css);
    assert.ok(declared, `${name} is declared in motion.css`);
    assert.deepEqual(parse(declared[1]), MOTION[key], name);
  }
  assert.equal(MOTION.menuLead, 350);
  assert.equal(MOTION.menuTrail, 550);
});

test('parsers read CSS times and curves, and refuse anything else', () => {
  assert.equal(parseMs(' 350ms'), 350);
  assert.equal(parseMs('.35s'), 350);
  assert.equal(parseMs('fast'), null);
  assert.deepEqual(parseBezier(' cubic-bezier(.2, .8, .2, 1) '), [0.2, 0.8, 0.2, 1]);
  assert.equal(parseBezier('ease-out'), null);
  assert.equal(parseBezier('cubic-bezier(.2, .8)'), null);
});

test('bezier follows the CSS curve: fixed ends, always rising, decelerating', () => {
  const curve = bezier(MOTION.easeOut);
  assert.equal(curve(0), 0);
  assert.equal(curve(1), 1);
  assert.ok(Math.abs(curve(0.275) - 0.8) < 1e-4, 'the point at t = 0.5 of cubic-bezier(.2, .8, .2, 1)');
  let last = 0;
  for (let i = 1; i <= 100; i += 1) {
    const y = curve(i / 100);
    assert.ok(y >= last, `rises at ${i}`);
    last = y;
  }
  assert.ok(curve(0.5) > 0.9, 'most of the way by half time');
  const straight = bezier([0, 0, 1, 1]);
  assert.ok(Math.abs(straight(0.3) - 0.3) < 1e-6);
});

test('the mark sits on the bottom edge of the chosen item, in whole pixels inside the nav', () => {
  const nav = {left: 100, top: 10};
  assert.deepEqual(indicatorBox(nav, {left: 132.4, right: 201.6, bottom: 54}), {x: 32, w: 70, y: 44});
  // a wider badge moves the next item: the same calculation gives the new place
  assert.deepEqual(indicatorBox(nav, {left: 140.4, right: 209.6, bottom: 54}), {x: 40, w: 70, y: 44});
  // an item on the second row of a wrapped menu
  assert.deepEqual(indicatorBox(nav, {left: 100, right: 180, bottom: 102}), {x: 0, w: 80, y: 92});
  assert.equal(indicatorTransform({x: 32, w: 70, y: 44}), 'translate(32px, 44px) scaleX(70)');
});

test('sliding right: the right edge arrives first (0.35 s), the left edge follows (0.55 s), and the mark stretches', () => {
  const from = {x: 0, w: 80, y: 44}, to = {x: 300, w: 60, y: 44};
  const {frames, duration} = indicatorKeyframes(from, to);
  assert.equal(duration, 550);
  assert.deepEqual(Object.keys(frames[0]).sort(), ['offset', 'transform'], 'only transform moves');
  assert.equal(frames[0].transform, indicatorTransform(from));
  assert.equal(frames.at(-1).transform, indicatorTransform(to));
  assert.equal(frames[0].offset, 0);
  assert.equal(frames.at(-1).offset, 1);
  const steps = frames.map(edges);
  steps.forEach((s, i) => {
    assert.equal(s.y, 44);
    assert.ok(s.width >= 1);
    if (i) {
      assert.ok(s.left >= steps[i - 1].left - 0.01, 'left edge only moves forward');
      assert.ok(s.right >= steps[i - 1].right - 0.01, 'right edge only moves forward');
    }
  });
  const atLead = steps[frames.findIndex(f => f.offset * duration >= 350)];
  assert.equal(atLead.right, 360, 'the leading edge has arrived at 0.35 s');
  assert.ok(atLead.left < 300, 'the trailing edge is still on its way');
  assert.ok(Math.max(...steps.map(s => s.width)) > 80, 'wider than either item on the way');
});

test('sliding left mirrors it: the left edge leads', () => {
  const from = {x: 300, w: 60, y: 44}, to = {x: 0, w: 80, y: 44};
  const {frames, duration} = indicatorKeyframes(from, to);
  const steps = frames.map(edges);
  assert.equal(frames[0].transform, indicatorTransform(from));
  assert.equal(frames.at(-1).transform, indicatorTransform(to));
  const atLead = steps[frames.findIndex(f => f.offset * duration >= 350)];
  assert.equal(atLead.left, 0);
  assert.ok(atLead.right > 80);
  assert.ok(Math.max(...steps.map(s => s.width)) > 80);
});

test('the times and the curve come from the caller (the CSS variables at run time)', () => {
  const {frames, duration} = indicatorKeyframes({x: 0, w: 50, y: 44}, {x: 100, w: 50, y: 44}, {lead: 100, trail: 200, ease: [0, 0, 1, 1], samples: 4});
  assert.equal(duration, 200);
  assert.deepEqual(frames.map(f => f.offset), [0, 0.25, 0.5, 0.75, 1]);
  assert.deepEqual(frames.map(f => edges(f).right), [50, 100, 150, 150, 150]);
  assert.deepEqual(frames.map(f => edges(f).left), [0, 25, 50, 75, 100]);
});

test('no slide: nothing to slide from, the same place, or another row of a wrapped menu', () => {
  const box = {x: 10, w: 60, y: 44};
  assert.equal(indicatorKeyframes(null, box), null);
  assert.equal(indicatorKeyframes(box, {...box}), null);
  assert.equal(indicatorKeyframes(box, {x: 10, w: 60, y: 92}), null);
});

test('when the mark slides and when it is put straight in place', () => {
  const a = {x: 0, w: 80, y: 44}, b = {x: 300, w: 60, y: 44}, wrapped = {x: 0, w: 60, y: 92};
  // reload or direct address: the first placement never slides
  assert.equal(indicatorStep({prevKey: undefined, key: '/console/web', prevBox: null, box: b}), 'place');
  // a re-render where nothing moved (60 s refresh): a running slide is left alone
  assert.equal(indicatorStep({prevKey: '/console', key: '/console', prevBox: a, box: {...a}}), 'keep');
  // window resize, a badge that changed width, AI 후보 added or removed: same item, new place, no slide
  assert.equal(indicatorStep({prevKey: '/console/web', key: '/console/web', prevBox: b, box: {x: 320, w: 60, y: 44}}), 'place');
  assert.equal(indicatorStep({prevKey: '/console/web', key: '/console/web', prevBox: b, box: wrapped}), 'place');
  // the chosen item changed
  assert.equal(indicatorStep({prevKey: '/console', key: '/console/web', prevBox: a, box: b}), 'slide');
  // … to another row of a wrapped menu, with reduced motion, or in a hidden tab: straight there
  assert.equal(indicatorStep({prevKey: '/console', key: '/console/web', prevBox: a, box: wrapped}), 'place');
  assert.equal(indicatorStep({prevKey: '/console', key: '/console/web', prevBox: a, box: b, reduced: true}), 'place');
  assert.equal(indicatorStep({prevKey: '/console', key: '/console/web', prevBox: a, box: b, hidden: true}), 'place');
  // an address with no menu item hides the mark; coming back from it does not slide
  assert.equal(indicatorStep({prevKey: '/console', key: null, prevBox: a, box: null}), 'hide');
  assert.equal(indicatorStep({prevKey: null, key: '/console/web', prevBox: null, box: b}), 'place');
});

test('menuKey: the item an address belongs to', () => {
  assert.equal(menuKey('/console'), '/console');
  assert.equal(menuKey('/console/tickets/T-20261130-001'), '/console/tickets');
  assert.equal(menuKey('/console/escalations'), '/console/escalations');
  assert.equal(menuKey('/console/nowhere'), null);
  assert.equal(menuKey('/console/web/extra'), null);
  assert.equal(menuKey(AI_MENU[0]), null);                      // not in the menu while the setting is off
  assert.equal(menuKey(AI_MENU[0], [...MENU, AI_MENU]), AI_MENU[0]);
});

test('TopBar: one hidden mark in the nav, and the menu itself is what it was', () => {
  const nav = navOf(markup('/console/tickets/T-1', false));
  assert.equal(nav.match(/class="menu-indicator"/g).length, 1);
  assert.match(nav, /<span class="menu-indicator" aria-hidden="true"><\/span><\/nav>$/);
  assert.ok(!/data-indicator/.test(nav), 'not measured on the server: the items keep their own underline');
  assert.deepEqual(nav.match(/href="[^"]*"/g), MENU.map(([path]) => `href="${path}"`));
  assert.deepEqual(nav.match(/<a [^>]*aria-current="page"[^>]*>/g).length, 1);
  assert.match(nav, /<a href="\/console\/tickets" aria-current="page">티켓/);
  assert.equal(navOf(markup('/console/nowhere', false)).includes('aria-current'), false);
  assert.equal(navOf(markup('/console', true)).match(/href="[^"]*"/g).length, MENU.length + 1);
});

test('the mark keeps the current look and moves by transform only', () => {
  const rule = /\.menu-indicator \{([^}]*)\}/.exec(css)[1];
  assert.match(rule, /height: 2px/);
  assert.match(rule, /background: var\(--accent\)/);
  assert.ok(!/transition|animation/.test(rule), 'no CSS transition on the mark: the slide is one transform animation');
  assert.ok(!/transition[^;]*\b(left|right|top|width|height)\b/.test(css), 'no layout property is animated');
  // the per-item underline is switched off only once the mark has been measured
  assert.match(css, /\.topbar nav\[data-indicator\] a\[aria-current=page\] \{ box-shadow: none; \}/);
  assert.match(read('../src/style.css'), /\.topbar nav a\[aria-current=page\] \{[^}]*box-shadow: inset 0 -2px 0 var\(--accent\)/);
  assert.ok(!read('../src/style.css').includes('menu-indicator'), 'style.css is not touched');
  const hook = read('../src/lib/useMenuIndicator.js');
  assert.ok(!/style\.(left|width|top|right)\b/.test(hook), 'the hook writes transform only');
});
