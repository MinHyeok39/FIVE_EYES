// Console motion, step 1: the menu's selection mark (plan 2026-11-30, sections 4-1 and 14-3).
// Since UI stage 2 (2026-12-01) the menu is the sidebar and the mark a vertical bar at its left edge: the same rules,
// turned from left-to-right to top-to-bottom.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {AI_MENU, MENU, menuKey} from '../src/lib/menu.js';
import {MOTION, MOTION_VARS, bezier, indicatorBox, indicatorKeyframes, indicatorScale, indicatorStep, indicatorTransform, parseBezier, parseMs} from '../src/lib/motion.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const css = read('../src/styles/motion.css');

let server, Sidebar;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  Sidebar = (await server.ssrLoadModule('/src/components/Sidebar.jsx')).default;
});
after(() => server.close());

const markup = (pathname, aiMenu) => renderToStaticMarkup(createElement(Sidebar, {pathname, query: '', aiMenu}));
const navOf = html => /<nav[^>]*>.*?<\/nav>/s.exec(html)[0];
// translate(Xpx, Ypx) scaleY(S) → the mark's upper end, lower end and left edge in pixels; S is a share of the base (the nav's height)
const BASE = 1000;
const edges = (frame, base = BASE) => {
  const [, x, y, s] = /^translate\((-?[\d.]+)px, (-?[\d.]+)px\) scaleY\(([\d.]+)\)$/.exec(frame.transform).map(Number);
  return {top: y, bottom: y + s * base, height: s * base, x};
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

test('the mark covers the chosen item\'s whole box from its upper to its lower edge, as measured — nothing is rounded', () => {
  const nav = {left: 12, top: 100, height: 600};
  const box = indicatorBox(nav, {left: 12, top: 132.4, bottom: 168.9});
  close(box.y, 32.4);
  close(box.h, 36.5, 'the item\'s full height');
  close(box.x, 0, 'at the menu\'s left edge');
  assert.equal(box.base, 600, 'the scale is a share of the nav\'s height');
  // one more group above (AI 후보 shown) moves the item down: the same calculation gives the new place
  close(indicatorBox(nav, {left: 12, top: 188.4, bottom: 224.9}).y, 88.4);
  // the first item of the menu
  const first = indicatorBox(nav, {left: 12, top: 116, bottom: 152});
  assert.deepEqual([first.x, first.y, first.h], [0, 16, 36]);
  // a nav that is not laid out has nothing to show
  assert.equal(indicatorBox({left: 0, top: 0, height: 0}, {left: 0, top: 0, bottom: 0}), null);
  assert.equal(indicatorTransform({x: 0, y: 32.4, h: 36, base: 600}), 'translate(0px, 32.4px) scaleY(0.06)');
  assert.equal(indicatorTransform({x: 0, y: 44, h: 36, base: 555}), 'translate(0px, 44px) scaleY(0.064865)');
});

test('the base of the scale is the nav\'s height, so the drawn length is the item\'s at any nav height', () => {
  assert.equal(indicatorScale(36.5, 600), 36.5 / 600);
  assert.equal(indicatorScale(600, 600), 1, 'an item as tall as the nav is the bar itself');
  for (const base of [540, 599.5, 720, 880.25]) {
    for (const h of [36, 36.5, 40, 33.3]) {
      const box = indicatorBox({left: 12, top: 20, height: base}, {left: 12, top: 20 + 14, bottom: 20 + 14 + h});
      const drawn = edges({transform: indicatorTransform(box)}, base);
      close(drawn.height, h, `nav ${base}, item ${h}`);
      close(drawn.top, 14);
    }
  }
  // the same item after the nav got taller (a taller window, one more menu item): another base, another scale, the same length
  const low = indicatorBox({left: 0, top: 0, height: 560}, {left: 0, top: 100, bottom: 136.5});
  const tall = indicatorBox({left: 0, top: 0, height: 600}, {left: 0, top: 100, bottom: 136.5});
  assert.notEqual(indicatorTransform(low), indicatorTransform(tall));
  assert.equal(indicatorStep({prevKey: '/console/web', key: '/console/web', prevBox: low, box: tall}), 'place', 'a new base alone moves the mark');
});

// What was seen in Chrome at 75% zoom (2026-11-30, on the old horizontal menu): the bar was as many DEVICE pixels long
// as the item is CSS pixels wide — a 1px box drawn as one whole device pixel and scaled from there. This is that model,
// not a browser measurement; it holds for a height as for a width.
test('a box fitted to whole device pixels before scaling: a 1px base is off by the zoom factor, the nav as base by less than a pixel', () => {
  const painted = (base, scale, dpr) => Math.max(1, Math.round(base * dpr)) * scale;   // device pixels
  for (const dpr of [0.75, 1, 1.25]) {
    for (const [h, nav] of [[36, 576], [36.5, 613.4], [40, 540]]) {
      const want = h * dpr;
      const tall = painted(nav, indicatorScale(h, nav), dpr);
      assert.ok(Math.abs(tall - want) < 0.5, `nav base, dpr ${dpr}, item ${h}: ${tall.toFixed(2)} vs ${want.toFixed(2)}`);
      const onePixel = painted(1, h, dpr);
      if (dpr === 1) close(onePixel, want);
      else assert.ok(Math.abs(onePixel - want) > 0.15 * want, `1px base, dpr ${dpr}: ${onePixel.toFixed(1)} vs ${want.toFixed(1)}`);
    }
  }
  close(painted(1, 66.6, 0.75), 66.6, 'the reported case on the old menu: 공격자, about 67 device pixels where 50 are right');
});

test('sliding down: the lower end arrives first (0.35 s), the upper end follows (0.55 s), and the mark stretches', () => {
  const from = {x: 0, y: 0, h: 36, base: BASE}, to = {x: 0, y: 300, h: 40, base: BASE};
  const {frames, duration} = indicatorKeyframes(from, to);
  assert.equal(duration, 550);
  assert.deepEqual(Object.keys(frames[0]).sort(), ['offset', 'transform'], 'only transform moves');
  assert.equal(frames[0].transform, indicatorTransform(from));
  assert.equal(frames.at(-1).transform, indicatorTransform(to));
  assert.equal(frames[0].offset, 0);
  assert.equal(frames.at(-1).offset, 1);
  const steps = frames.map(f => edges(f));
  steps.forEach((s, i) => {
    assert.equal(s.x, 0);
    assert.ok(s.height >= 1);
    if (i) {
      assert.ok(s.top >= steps[i - 1].top - 0.01, 'upper end only moves forward');
      assert.ok(s.bottom >= steps[i - 1].bottom - 0.01, 'lower end only moves forward');
    }
  });
  const atLead = steps[frames.findIndex(f => f.offset * duration >= 350)];
  close(atLead.bottom, 340, 'the leading end has arrived at 0.35 s');
  assert.ok(atLead.top < 300, 'the trailing end is still on its way');
  assert.ok(Math.max(...steps.map(s => s.height)) > 40, 'longer than either item on the way');
});

test('sliding up mirrors it: the upper end leads', () => {
  const from = {x: 0, y: 300, h: 40, base: BASE}, to = {x: 0, y: 0, h: 36, base: BASE};
  const {frames, duration} = indicatorKeyframes(from, to);
  const steps = frames.map(f => edges(f));
  assert.equal(frames[0].transform, indicatorTransform(from));
  assert.equal(frames.at(-1).transform, indicatorTransform(to));
  const atLead = steps[frames.findIndex(f => f.offset * duration >= 350)];
  assert.equal(atLead.top, 0);
  assert.ok(atLead.bottom > 36);
  assert.ok(Math.max(...steps.map(s => s.height)) > 40);
});

test('the times and the curve come from the caller (the CSS variables at run time)', () => {
  const {frames, duration} = indicatorKeyframes({x: 0, y: 0, h: 50, base: BASE}, {x: 0, y: 100, h: 50, base: BASE}, {lead: 100, trail: 200, ease: [0, 0, 1, 1], samples: 4});
  assert.equal(duration, 200);
  assert.deepEqual(frames.map(f => f.offset), [0, 0.25, 0.5, 0.75, 1]);
  assert.deepEqual(frames.map(f => Math.round(edges(f).bottom * 100) / 100), [50, 100, 150, 150, 150]);
  assert.deepEqual(frames.map(f => edges(f).top), [0, 25, 50, 75, 100]);
});

test('a slide that starts in a nav of another height ends as a share of the nav as it is now', () => {
  // the window was made taller while the mark was on its way: the nav is 40px taller than when the slide was measured
  const from = {x: 0, y: 0, h: 36, base: 560}, to = {x: 0, y: 300, h: 40, base: 600};
  const {frames} = indicatorKeyframes(from, to);
  close(edges(frames[0], 600).height, 36, 'it starts as long as it was drawn');
  close(edges(frames.at(-1), 600).height, 40);
  assert.equal(frames.at(-1).transform, indicatorTransform(to));
});

test('no slide: nothing to slide from, the same place, or an item that is not in the same column', () => {
  const box = {x: 0, y: 10, h: 36, base: BASE};
  assert.equal(indicatorKeyframes(null, box), null);
  assert.equal(indicatorKeyframes(box, {...box}), null);
  assert.equal(indicatorKeyframes(box, {x: 240, y: 10, h: 36, base: BASE}), null);
});

test('when the mark slides and when it is put straight in place', () => {
  const a = {x: 0, y: 16, h: 36, base: BASE}, b = {x: 0, y: 300, h: 36, base: BASE}, aside = {x: 240, y: 300, h: 36, base: BASE};
  // reload or direct address: the first placement never slides
  assert.equal(indicatorStep({prevKey: undefined, key: '/console/web', prevBox: null, box: b}), 'place');
  // a re-render where nothing moved (60 s refresh): a running slide is left alone
  assert.equal(indicatorStep({prevKey: '/console', key: '/console', prevBox: a, box: {...a}}), 'keep');
  // window resize, AI 후보 added or removed: same item, new place, no slide
  assert.equal(indicatorStep({prevKey: '/console/web', key: '/console/web', prevBox: b, box: {x: 0, y: 320, h: 36, base: BASE}}), 'place');
  assert.equal(indicatorStep({prevKey: '/console/web', key: '/console/web', prevBox: b, box: {...b, y: 300.4}}), 'place', 'a fraction of a pixel counts');
  assert.equal(indicatorStep({prevKey: '/console/web', key: '/console/web', prevBox: b, box: aside}), 'place');
  // the chosen item changed
  assert.equal(indicatorStep({prevKey: '/console', key: '/console/web', prevBox: a, box: b}), 'slide');
  // … to an item that is not in the same column, with reduced motion, or in a hidden tab: straight there
  assert.equal(indicatorStep({prevKey: '/console', key: '/console/web', prevBox: a, box: aside}), 'place');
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

test('Sidebar: one hidden mark at the end of the nav, and the menu\'s items are what they were, in the same order', () => {
  const nav = navOf(markup('/console/tickets/T-1', false));
  assert.equal(nav.match(/class="menu-indicator"/g).length, 1);
  assert.match(nav, /<span class="menu-indicator" aria-hidden="true"><\/span><\/nav>$/);
  assert.ok(!/data-indicator/.test(nav), 'not measured on the server: the items keep their own edge');
  assert.deepEqual(nav.match(/href="[^"]*"/g), MENU.map(([path]) => `href="${path}"`));
  assert.deepEqual(nav.match(/<a [^>]*aria-current="page"[^>]*>/g).length, 1);
  assert.match(nav, /<a href="\/console\/tickets" class="nav-item" aria-current="page">.*?<span class="nav-label nav-more">티켓<\/span>/s);
  assert.equal(navOf(markup('/console/nowhere', false)).includes('aria-current'), false);
  assert.equal(navOf(markup('/console', true)).match(/href="[^"]*"/g).length, MENU.length + 1);
});

test('the mark is a bar at the menu\'s left edge and moves by transform only', () => {
  const rule = /\.menu-indicator \{([^}]*)\}/.exec(css)[1];
  assert.match(rule, /top: 0; left: 0; width: 3px; height: 100%;/, 'the bar\'s own box is the nav\'s height: the base of the scale');
  assert.ok(!/height: 1px/.test(rule), 'never a 1px box scaled up');
  assert.match(rule, /transform-origin: 0 0;/);
  // the base is the nav's own box only while the nav has no border (the bar is laid out inside it)
  const shell = read('../src/styles/shell.css');
  for (const [name, text] of [['shell.css', shell], ['motion.css', css]]) {
    for (const [, body] of text.matchAll(/(?:^|\n)\.sidebar nav \{([^}]*)\}/g)) assert.ok(!/border/.test(body), `${name}: .sidebar nav has no border`);
  }
  assert.match(shell, /\.sidebar nav \{ position: relative;/, 'the bar is laid out in the nav');
  assert.match(rule, /background: var\(--accent\)/);
  assert.ok(!/transition|animation/.test(rule), 'no CSS transition on the mark: the slide is one transform animation');
  // nothing that is laid out is animated, but for the page's left edge beside the sidebar (2026-12-01, tests/shell.test.mjs)
  const transitions = [...css.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/transition\s*:\s*([^;]+);/g)].map(m => m[1]);
  assert.deepEqual(transitions, ['padding-left var(--motion-nav-push) var(--motion-ease-out)', 'none'], 'no other layout property, and none on the mark');
  // the per-item edge is switched off only once the mark has been measured
  assert.match(css, /\.sidebar nav\[data-indicator\] a\[aria-current=page\] \{ box-shadow: none; \}/);
  assert.match(shell, /\.nav-item\[aria-current=page\] \{[^}]*box-shadow: inset 3px 0 0 var\(--accent\)/);
  for (const [name, text] of [['style.css', read('../src/style.css')], ['shell.css', shell]]) assert.ok(!text.includes('menu-indicator'), `${name} does not draw the mark`);
  const hook = read('../src/lib/useMenuIndicator.js');
  assert.ok(!/style\.(left|width|top|right|height)\b/.test(hook), 'the hook writes transform only');
  assert.ok(!/Math\.round/.test(hook), 'the hook rounds nothing');
  assert.match(hook, /const navBox = frameOf\(n\);\s*const box = link \? indicatorBox\(navBox, link\.getBoundingClientRect\(\)\) : null;/);
  assert.match(hook, /return \{left: box\.left, top: box\.top - nav\.scrollTop, height: nav\.clientHeight\};/, 'the nav\'s frame follows its own scrolling');
  assert.match(hook, /return \{x: m\.e, y: m\.f, h: m\.d \* base, base\};/, 'mid-slide the drawn length is the scale times the nav\'s height');
  const lib = read('../src/lib/motion.js');
  const marks = lib.slice(lib.indexOf('export function indicatorBox'), lib.indexOf('export function indicatorKeyframes'));
  assert.ok(!/Math\.round/.test(marks), 'no whole-pixel rounding of the place or the length');
});
