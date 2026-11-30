// Console motion, step 4a: intro → console entry (plan 2026-11-30, section 4-4; decisions D1, D6, D11). Preview key: ?transition=1.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {after, before, mock, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {transitionOn, withoutIntroKeys} from '../src/lib/mapQuery.js';
import {MOTION, MOTION_VARS} from '../src/lib/motion.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const css = read('../src/styles/motion.css');
const rules = css.replace(/\/\*[\s\S]*?\*\//g, '');
const rule = selector => rules.split('}').map(r => r.split('{')).find(([s]) => s.trim() === selector)?.[1] ?? null;

let server, beginTransition, endTransition, enterOrigin, enterShape, subscribeTransition, transitionState, TransitionOverlay;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  // through Vite like the app: transition.js imports its neighbour without a file extension, and the overlay shares its state
  ({beginTransition, endTransition, enterOrigin, enterShape, subscribeTransition, transitionState} = await server.ssrLoadModule('/src/lib/transition.js'));
  ({default: TransitionOverlay} = await server.ssrLoadModule('/src/components/TransitionOverlay.jsx'));
});
after(() => server.close());

const ORIGIN = {x: 1770, y: 38, r: 2058};
function fakeEnv({reduced = false, hidden = false} = {}) {
  const log = {busy: 0, released: 0, timers: [], cancelled: []};
  const env = {
    reduced: () => reduced, hidden: () => hidden, ms: () => MOTION.enter,
    later: (fn, ms) => log.timers.push({fn, ms}) - 1,
    cancel: id => log.cancelled.push(id),
    busy: () => { log.busy += 1; return () => { log.released += 1; }; },
  };
  return {env, log};
}
// go() also notes whether the cover was already up when the move ran
const mover = () => { const m = {count: 0, covered: null, go: () => { m.count += 1; m.covered = transitionState().active; }}; return m; };

test('the entry time and curve in motion.css are the ones lib/motion.js falls back to; the effect stays under a second', () => {
  for (const key of ['enter', 'easeInOut']) {
    const [name, parse] = MOTION_VARS[key];
    const declared = new RegExp(`${name}:\\s*([^;]+);`).exec(css);
    assert.ok(declared, `${name} is declared in motion.css`);
    assert.deepEqual(parse(declared[1]), MOTION[key], name);
  }
  assert.equal(MOTION.enter, 800);
  assert.ok(MOTION.enter < 1000);
});

test('the cover opens from the middle of the pressed button and reaches the farthest corner of the window', () => {
  // the button sits at the top right of a 1920×1080 window: the far corner is the bottom left
  const o = enterOrigin({left: 1700, top: 20, width: 140, height: 36}, {width: 1920, height: 1080});
  assert.deepEqual([o.x, o.y], [1770, 38]);
  assert.equal(o.r, Math.ceil(Math.hypot(1770, 1042)) + 4);
  assert.ok(o.r <= Math.hypot(1920, 1080) + 5, 'never farther than the window is across');
  // every corner is inside the circle at the end, from wherever it starts
  for (const [left, top] of [[0, 0], [890, 522], [1780, 1044], [10, 1000]]) {
    const {x, y, r} = enterOrigin({left, top, width: 140, height: 36}, {width: 1920, height: 1080});
    for (const [cx, cy] of [[0, 0], [1920, 0], [0, 1080], [1920, 1080]]) assert.ok(Math.hypot(cx - x, cy - y) + 3 <= r, `${left},${top} → ${cx},${cy}`);
  }
  // whole pixels, also for a scaled button (presenting mode)
  const scaled = enterOrigin({left: 1700.4, top: 20.2, width: 119.3, height: 30.6}, {width: 1440, height: 900});
  assert.ok([scaled.x, scaled.y, scaled.r].every(Number.isInteger));
});

test('no effect, only the move: no origin, reduced motion, a hidden tab', () => {
  for (const [origin, options] of [[null, {}], [ORIGIN, {reduced: true}], [ORIGIN, {hidden: true}]]) {
    const {env, log} = fakeEnv(options), m = mover();
    assert.equal(beginTransition(origin, m.go, env), 'now', JSON.stringify(options));
    assert.equal(m.count, 1);
    assert.equal(m.covered, false);
    assert.equal(transitionState().active, false);
    assert.equal(log.timers.length, 0);
    assert.equal(log.busy, 0);
  }
});

test('with the effect the move still runs at once and once: a second press while it plays does nothing', () => {
  const {env, log} = fakeEnv(), m = mover();
  assert.equal(beginTransition(ORIGIN, m.go, env), 'cover');
  assert.equal(m.count, 1, 'the console mounts and loads under the cover');
  assert.equal(m.covered, true, 'the cover is up before the screen changes');
  assert.deepEqual(transitionState(), {active: true, origin: ORIGIN});
  assert.equal(log.busy, 1);
  // pressed again, by any path, while it plays
  const again = mover(), second = fakeEnv();
  assert.equal(beginTransition(ORIGIN, again.go, second.env), 'busy');
  assert.equal(beginTransition(null, again.go, second.env), 'busy');
  assert.equal(again.count, 0, 'the move is not repeated');
  assert.equal(second.log.timers.length, 0);
  assert.equal(m.count, 1);
  // Esc, a click, the end of the animation: over at once, and only once
  endTransition();
  assert.equal(transitionState().active, false);
  assert.deepEqual(log.cancelled, [0], 'the watchdog is cancelled');
  assert.equal(log.released, 1);
  endTransition();
  endTransition();
  assert.equal(log.released, 1);
  assert.deepEqual(log.cancelled, [0]);
  assert.equal(m.count, 1, 'ending never moves');
  // and the next entry plays again
  const next = fakeEnv(), n = mover();
  assert.equal(beginTransition(ORIGIN, n.go, next.env), 'cover');
  assert.equal(n.count, 1);
  endTransition();
});

test('the cover comes off by a timer even if the animation never reports its end', () => {
  const {env, log} = fakeEnv(), m = mover();
  beginTransition(ORIGIN, m.go, env);
  assert.equal(log.timers.length, 1);
  assert.equal(log.timers[0].ms, MOTION.enter + 200, 'a little after the animation, so the animation ends it first');
  log.timers[0].fn();
  assert.equal(transitionState().active, false);
  assert.equal(log.released, 1);
  log.timers[0].fn();                                   // a late timer changes nothing
  assert.equal(log.released, 1);
  assert.equal(m.count, 1);

  // the same with the module's own timer (no stylesheet here, so the time is MOTION.enter)
  mock.timers.enable({apis: ['setTimeout']});
  try {
    const real = mover();
    assert.equal(beginTransition(ORIGIN, real.go), 'cover');
    mock.timers.tick(MOTION.enter + 199);
    assert.equal(transitionState().active, true);
    mock.timers.tick(1);
    assert.equal(transitionState().active, false);
    assert.equal(real.count, 1);
  } finally {
    mock.timers.reset();
  }
});

test('a move that fails does not leave the cover up', () => {
  const {env, log} = fakeEnv();
  let tries = 0;
  assert.throws(() => beginTransition(ORIGIN, () => { tries += 1; throw new Error('navigation failed'); }, env), /navigation failed/);
  assert.equal(tries, 1);
  assert.equal(transitionState().active, false);
  assert.equal(log.released, 1);
  assert.deepEqual(log.cancelled, [0]);
});

test('the overlay is told when the cover goes up and when it comes off, and the idle state is one object', () => {
  const idle = transitionState();
  let calls = 0;
  const off = subscribeTransition(() => { calls += 1; });
  const {env} = fakeEnv();
  beginTransition(ORIGIN, () => {}, env);
  assert.equal(calls, 1);
  endTransition();
  assert.equal(calls, 2);
  endTransition();
  assert.equal(calls, 2, 'nothing to tell when nothing changed');
  assert.equal(transitionState(), idle, 'the same object again, so React sees no change while idle');
  off();
  beginTransition(ORIGIN, () => {}, env);
  endTransition();
  assert.equal(calls, 2);
});

test('the overlay draws nothing at rest and one decorative element while the cover is up', () => {
  assert.equal(renderToStaticMarkup(createElement(TransitionOverlay)), '');
  beginTransition(ORIGIN, () => {}, fakeEnv().env);
  try {
    assert.equal(renderToStaticMarkup(createElement(TransitionOverlay)),
      '<div class="enter-fx" data-fx="fade" aria-hidden="true" style="--enter-x:1770px;--enter-y:38px;--enter-end:2058px"></div>');
  } finally {
    endTransition();
  }
  assert.equal(renderToStaticMarkup(createElement(TransitionOverlay)), '');
  // the circle needs registered custom properties; without them the cover only fades
  assert.equal(enterShape({registerProperty() {}}), 'ring');
  assert.equal(enterShape({}), 'fade');
  assert.equal(enterShape(undefined), 'fade');
  const overlay = read('../src/components/TransitionOverlay.jsx');
  assert.match(overlay, /if \(e\.key === 'Escape'\) endTransition\(\);/);
  assert.match(overlay, /if \(document\.hidden\) endTransition\(\);/, 'a tab that gets hidden ends it on the final state');
  assert.match(overlay, /onClick=\{\(\) => endTransition\(\)\} onAnimationEnd=\{\(\) => endTransition\(\)\}/);
});

test('motion.css: the cover is above everything, in the design\'s own colors, with a 2px accent edge', () => {
  assert.match(rule('.enter-fx'), /position: fixed; inset: 0; z-index: 1000;/);
  const layers = ['../src/style.css', '../src/styles/mdr.css'].flatMap(f => [...read(f).matchAll(/z-index:\s*(\d+)/g)].map(m => Number(m[1])));
  assert.ok(layers.length > 0 && Math.max(...layers) < 1000, 'no layer of the app is above the cover');
  const ring = rule('.enter-fx[data-fx="ring"]'), fade = rule('.enter-fx[data-fx="fade"]');
  const r = 'calc(var(--enter-p) * var(--enter-end, 150vmax)';
  assert.ok(ring.includes(`radial-gradient(circle at var(--enter-x, 50%) var(--enter-y, 50%), transparent ${r} - 3px), var(--accent) ${r} - 2px), var(--accent) ${r}), var(--bg) ${r} + 1px))`),
    'a clear circle around the button, a 2px accent edge, the page color outside');
  assert.match(fade, /background: var\(--bg\);/);
  const section = rules.slice(rules.indexOf('@property --enter-p'), rules.indexOf('@media (prefers-reduced-motion'));
  assert.ok(!/#[0-9a-f]{3,8}\b|\brgba?\(|\bhsla?\(/i.test(section), 'no new color');
  const tokens = read('../src/styles/tokens.css');
  for (const name of ['--accent', '--bg']) assert.match(tokens, new RegExp(`${name}:`), `${name} is a design token`);
  for (const word of ['enter-fx', 'enter-open', '--enter-']) assert.ok(!read('../src/style.css').includes(word), `style.css: ${word}`);
});

test('motion.css: the circle grows through a registered number, once, for --motion-enter; reduced motion hides the cover', () => {
  assert.match(rules, /@property --enter-p \{ syntax: '<number>'; inherits: false; initial-value: 0; \}/);
  assert.match(rule('.enter-fx[data-fx="ring"]'), /animation: enter-open var\(--motion-enter\) var\(--motion-ease-in-out\) both;/);
  assert.match(rule('.enter-fx[data-fx="fade"]'), /animation: enter-fade var\(--motion-enter\) var\(--motion-ease-in\) both;/);
  assert.match(rules, /@keyframes enter-open \{ to \{ --enter-p: 1; \} \}/);
  assert.match(rules, /@keyframes enter-fade \{ to \{ opacity: 0; \} \}/);
  assert.ok(!/infinite|alternate/.test(rule('.enter-fx[data-fx="ring"]') + rule('.enter-fx[data-fx="fade"]')), 'it plays once');
  const reduced = /@media \(prefers-reduced-motion: reduce\) \{([\s\S]*)\}\s*$/.exec(rules)[1];
  assert.match(reduced, /\.enter-fx \{ display: none; \}/);
});

test('the preview key turns the effect on and never reaches the console address', () => {
  assert.equal(transitionOn('?transition=1'), true);
  for (const off of ['', '?transition=0', '?transition=a', '?transition=', '?map=flat', '?transition=11']) assert.equal(transitionOn(off), false, off);
  assert.equal(withoutIntroKeys('?transition=1'), '');
  assert.equal(withoutIntroKeys('?transition=1&range=7d&map=flat'), '?range=7d');
  assert.equal(withoutIntroKeys('?range=24h&attacker=kali&transition=1'), '?range=24h&attacker=kali');
});

test('the button moves through the entry only on a plain press with the preview key; App keeps the cover outside the routes', () => {
  const page = read('../src/pages/IntroPage.jsx');
  assert.match(page, /const consoleTo = '\/console' \+ withoutIntroKeys\(search\);/);
  assert.ok(page.includes('<Link className="enter-button hud-enter" to={consoleTo} onClick={enter}>관제 콘솔 진입 <span aria-hidden="true">→</span></Link>'), 'the same button and words');
  assert.match(page, /if \(!transitionOn\(search\) \|\| e\.defaultPrevented \|\| e\.button !== 0 \|\| e\.metaKey \|\| e\.ctrlKey \|\| e\.shiftKey \|\| e\.altKey\) return;/);
  assert.match(page, /beginTransition\(originOf\(e\.currentTarget\), \(\) => navigate\(consoleTo\)\);/, 'from the button itself, for a click and for Enter alike');
  const app = read('../src/App.jsx');
  assert.match(app, /<\/AlertCenter>\s*(\{\/\*[^*]*\*\/\}\s*)?<TransitionOverlay \/>\s*<\/>/, 'after the route outlet, not inside it');
  assert.equal(app.split('<TransitionOverlay').length - 1, 1);
  for (const file of ['../src/components/Link.jsx', '../src/lib/router.js']) assert.ok(!/ransition/.test(read(file)), `${file} is not changed for it`);
  const transition = read('../src/lib/transition.js');
  assert.match(transition, /if \(!origin \|\| env\.reduced\(\) \|\| env\.hidden\(\)\) \{\s*go\(\);\s*return 'now';/);
  assert.match(transition, /reduced: reducedMotion,\s*hidden: tabHidden,/);
});
