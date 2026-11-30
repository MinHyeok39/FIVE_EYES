// Console motion, step 1: the top menu's selection mark (plan 2026-11-30, sections 4-1 and 14-3).
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {MOTION, MOTION_VARS, bezier, indicatorBox, indicatorKeyframes, indicatorScale, indicatorStep, indicatorTransform, parseBezier, parseMs} from '../src/lib/motion.js';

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
// translate(Xpx, Ypx) scaleX(S) → the mark's left edge, right edge and bottom line in pixels; S is a share of the base (the nav's width)
const BASE = 1000;
const edges = (frame, base = BASE) => {
  const [, x, y, s] = /^translate\((-?[\d.]+)px, (-?[\d.]+)px\) scaleX\(([\d.]+)\)$/.exec(frame.transform).map(Number);
  return {left: x, right: x + s * base, width: s * base, y};
};
const close = (a, b, message) => assert.ok(Math.abs(a - b) < 0.01, `${message || 'close'}: ${a} vs ${b}`);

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

test('the mark covers the chosen item\'s whole box along its bottom edge, as measured — nothing is rounded', () => {
  const nav = {left: 100, top: 10, width: 900};
  const box = indicatorBox(nav, {left: 132.4, right: 199, bottom: 54.5});
  close(box.x, 32.4);
  close(box.w, 66.6, 'the item\'s full width, padding included');
  close(box.y, 44.5);
  assert.equal(box.base, 900, 'the scale is a share of the nav\'s width');
  // a wider badge moves the next item: the same calculation gives the new place
  close(indicatorBox(nav, {left: 140.4, right: 207, bottom: 54.5}).x, 40.4);
  // an item on the second row of a wrapped menu
  const second = indicatorBox(nav, {left: 100, right: 180, bottom: 102});
  assert.deepEqual([second.x, second.w, second.y], [0, 80, 92]);
  // a nav that is not laid out has nothing to show
  assert.equal(indicatorBox({left: 0, top: 0, width: 0}, {left: 0, right: 0, bottom: 0}), null);
  assert.equal(indicatorTransform({x: 32.4, w: 66.6, y: 44.5, base: 900}), 'translate(32.4px, 44.5px) scaleX(0.074)');
  assert.equal(indicatorTransform({x: 0, w: 124, y: 44, base: 1111}), 'translate(0px, 44px) scaleX(0.111611)');
});

test('the base of the scale is the nav\'s width, so the drawn length is the item\'s at any nav width', () => {
  assert.equal(indicatorScale(66.6, 900), 66.6 / 900);
  assert.equal(indicatorScale(900, 900), 1, 'an item as wide as the nav is the bar itself');
  for (const base of [640, 899.5, 1111, 1480.25]) {
    for (const w of [50, 66.6, 124, 93.3]) {
      const box = indicatorBox({left: 20, top: 0, width: base}, {left: 20 + 14, right: 20 + 14 + w, bottom: 44});
      const drawn = edges({transform: indicatorTransform(box)}, base);
      close(drawn.width, w, `nav ${base}, item ${w}`);
      close(drawn.left, 14);
    }
  }
  // the same item after the nav got wider (a badge, one more menu item): another base, another scale, the same length
  const narrow = indicatorBox({left: 0, top: 0, width: 800}, {left: 100, right: 166.6, bottom: 44});
  const wide = indicatorBox({left: 0, top: 0, width: 880}, {left: 100, right: 166.6, bottom: 44});
  assert.notEqual(indicatorTransform(narrow), indicatorTransform(wide));
  assert.equal(indicatorStep({prevKey: '/console/web', key: '/console/web', prevBox: narrow, box: wide}), 'place', 'a new base alone moves the mark');
});

// What was seen in Chrome at 75% zoom (2026-11-30): the bar was as many DEVICE pixels long as the item is CSS pixels
// wide — a 1px box drawn as one whole device pixel and scaled from there. This is that model, not a browser measurement.
test('a box fitted to whole device pixels before scaling: a 1px base is off by the zoom factor, the nav as base by less than a pixel', () => {
  const painted = (base, scale, dpr) => Math.max(1, Math.round(base * dpr)) * scale;   // device pixels
  for (const dpr of [0.75, 1, 1.25]) {
    for (const [w, nav] of [[66.6, 913.4], [124, 913.4], [50, 640]]) {
      const want = w * dpr;
      const wide = painted(nav, indicatorScale(w, nav), dpr);
      assert.ok(Math.abs(wide - want) < 0.5, `nav base, dpr ${dpr}, item ${w}: ${wide.toFixed(2)} vs ${want.toFixed(2)}`);
      const onePixel = painted(1, w, dpr);
      if (dpr === 1) close(onePixel, want);
      else assert.ok(Math.abs(onePixel - want) > 0.15 * want, `1px base, dpr ${dpr}: ${onePixel.toFixed(1)} vs ${want.toFixed(1)}`);
    }
  }
  close(painted(1, 66.6, 0.75), 66.6, 'the reported case: 공격자, about 67 device pixels where 50 are right');
});

test('sliding right: the right edge arrives first (0.35 s), the left edge follows (0.55 s), and the mark stretches', () => {
  const from = {x: 0, w: 80, y: 44, base: BASE}, to = {x: 300, w: 60, y: 44, base: BASE};
  const {frames, duration} = indicatorKeyframes(from, to);
  assert.equal(duration, 550);
  assert.deepEqual(Object.keys(frames[0]).sort(), ['offset', 'transform'], 'only transform moves');
  assert.equal(frames[0].transform, indicatorTransform(from));
  assert.equal(frames.at(-1).transform, indicatorTransform(to));
  assert.equal(frames[0].offset, 0);
  assert.equal(frames.at(-1).offset, 1);
  const steps = frames.map(f => edges(f));
  steps.forEach((s, i) => {
    assert.equal(s.y, 44);
    assert.ok(s.width >= 1);
    if (i) {
      assert.ok(s.left >= steps[i - 1].left - 0.01, 'left edge only moves forward');
      assert.ok(s.right >= steps[i - 1].right - 0.01, 'right edge only moves forward');
    }
  });
  const atLead = steps[frames.findIndex(f => f.offset * duration >= 350)];
  close(atLead.right, 360, 'the leading edge has arrived at 0.35 s');
  assert.ok(atLead.left < 300, 'the trailing edge is still on its way');
  assert.ok(Math.max(...steps.map(s => s.width)) > 80, 'wider than either item on the way');
});

test('sliding left mirrors it: the left edge leads', () => {
  const from = {x: 300, w: 60, y: 44, base: BASE}, to = {x: 0, w: 80, y: 44, base: BASE};
  const {frames, duration} = indicatorKeyframes(from, to);
  const steps = frames.map(f => edges(f));
  assert.equal(frames[0].transform, indicatorTransform(from));
  assert.equal(frames.at(-1).transform, indicatorTransform(to));
  const atLead = steps[frames.findIndex(f => f.offset * duration >= 350)];
  assert.equal(atLead.left, 0);
  assert.ok(atLead.right > 80);
  assert.ok(Math.max(...steps.map(s => s.width)) > 80);
});

test('the times and the curve come from the caller (the CSS variables at run time)', () => {
  const {frames, duration} = indicatorKeyframes({x: 0, w: 50, y: 44, base: BASE}, {x: 100, w: 50, y: 44, base: BASE}, {lead: 100, trail: 200, ease: [0, 0, 1, 1], samples: 4});
  assert.equal(duration, 200);
  assert.deepEqual(frames.map(f => f.offset), [0, 0.25, 0.5, 0.75, 1]);
  assert.deepEqual(frames.map(f => Math.round(edges(f).right * 100) / 100), [50, 100, 150, 150, 150]);
  assert.deepEqual(frames.map(f => edges(f).left), [0, 25, 50, 75, 100]);
});

test('a slide that starts in a nav of another width ends as a share of the nav as it is now', () => {
  // the badge of 티켓 appeared while the mark was on its way: the nav is 40px wider than when the slide was measured
  const from = {x: 0, w: 80, y: 44, base: 860}, to = {x: 300, w: 60, y: 44, base: 900};
  const {frames} = indicatorKeyframes(from, to);
  close(edges(frames[0], 900).width, 80, 'it starts as long as it was drawn');
  close(edges(frames.at(-1), 900).width, 60);
  assert.equal(frames.at(-1).transform, indicatorTransform(to));
});

test('no slide: nothing to slide from, the same place, or another row of a wrapped menu', () => {
  const box = {x: 10, w: 60, y: 44, base: BASE};
  assert.equal(indicatorKeyframes(null, box), null);
  assert.equal(indicatorKeyframes(box, {...box}), null);
  assert.equal(indicatorKeyframes(box, {x: 10, w: 60, y: 92, base: BASE}), null);
});

test('when the mark slides and when it is put straight in place', () => {
  const a = {x: 0, w: 80, y: 44, base: BASE}, b = {x: 300, w: 60, y: 44, base: BASE}, wrapped = {x: 0, w: 60, y: 92, base: BASE};
  // reload or direct address: the first placement never slides
  assert.equal(indicatorStep({prevKey: undefined, key: '/console/web', prevBox: null, box: b}), 'place');
  // a re-render where nothing moved (60 s refresh): a running slide is left alone
  assert.equal(indicatorStep({prevKey: '/console', key: '/console', prevBox: a, box: {...a}}), 'keep');
  // window resize, a badge that changed width, AI 후보 added or removed: same item, new place, no slide
  assert.equal(indicatorStep({prevKey: '/console/web', key: '/console/web', prevBox: b, box: {x: 320, w: 60, y: 44, base: BASE}}), 'place');
  assert.equal(indicatorStep({prevKey: '/console/web', key: '/console/web', prevBox: b, box: {...b, x: 300.4}}), 'place', 'a fraction of a pixel counts');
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
  assert.match(rule, /left: 0; width: 100%;/, 'the bar\'s own box is the nav\'s width: the base of the scale');
  assert.ok(!/width: 1px/.test(rule), 'never a 1px box scaled up');
  assert.match(rule, /transform-origin: 0 0;/);
  // the base is the nav's own box only while the nav has no border (the bar is laid out inside it)
  for (const file of ['../src/style.css', '../src/styles/motion.css']) {
    for (const [, body] of read(file).matchAll(/(?:^|\n)\.topbar nav \{([^}]*)\}/g)) assert.ok(!/border/.test(body), `${file}: .topbar nav has no border`);
  }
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
  assert.ok(!/Math\.round/.test(hook), 'the hook rounds nothing');
  assert.match(hook, /const navBox = n\.getBoundingClientRect\(\);\s*const box = link \? indicatorBox\(navBox, link\.getBoundingClientRect\(\)\) : null;/);
  assert.match(hook, /return \{x: m\.e, y: m\.f, w: m\.a \* base, base\};/, 'mid-slide the drawn length is the scale times the nav\'s width');
  const lib = read('../src/lib/motion.js');
  const marks = lib.slice(lib.indexOf('export function indicatorBox'), lib.indexOf('export function indicatorKeyframes'));
  assert.ok(!/Math\.round/.test(marks), 'no whole-pixel rounding of the place or the length');
});
