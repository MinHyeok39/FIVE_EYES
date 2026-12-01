// Console motion, step 3: count-up of the Dashboard's big numbers (plan 2026-11-30, section 4-3; decisions D2, D9).
import assert from 'node:assert/strict';
import {readFileSync, readdirSync} from 'node:fs';
import {after, before, test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import {num} from '../src/lib/format.js';
import {MOTION, MOTION_VARS, REVEAL_NAMES, countAt, countPlan, enterDuration, entranceLeft, runCount} from '../src/lib/motion.js';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const css = read('../src/styles/motion.css');
const rules = css.replace(/\/\*[\s\S]*?\*\//g, '');

let server, CountUp;
before(async () => {
  server = await createServer({appType: 'custom', logLevel: 'silent', server: {middlewareMode: true, watch: null}, optimizeDeps: {noDiscovery: true, include: []}});
  CountUp = (await server.ssrLoadModule('/src/components/CountUp.jsx')).default;
});
after(() => server.close());

const html = props => renderToStaticMarkup(createElement(CountUp, props));

test('the count times in motion.css are the ones lib/motion.js falls back to', () => {
  for (const key of ['countFirst', 'countUpdate']) {
    const [name, parse] = MOTION_VARS[key];
    assert.deepEqual(parse(new RegExp(`${name}:\\s*([^;]+);`).exec(css)[1]), MOTION[key], name);
  }
  assert.equal(MOTION.countFirst, 600);
  assert.equal(MOTION.countUpdate, 300);
});

test('first showing counts from 0 in 0.6 s; a new value counts from the shown one in 0.3 s', () => {
  assert.deepEqual(countPlan(null, 1234), {from: 0, to: 1234, ms: 600});
  assert.deepEqual(countPlan(undefined, 7), {from: 0, to: 7, ms: 600});
  assert.deepEqual(countPlan(1234, 1300), {from: 1234, to: 1300, ms: 300});
  assert.deepEqual(countPlan(1300, 1234), {from: 1300, to: 1234, ms: 300}, 'a smaller value counts down');
  assert.deepEqual(countPlan(0, 5), {from: 0, to: 5, ms: 300}, 'a zero that was shown is a shown value');
  assert.deepEqual(countPlan(5, 9, {first: 50, update: 20}), {from: 5, to: 9, ms: 20}, 'times come from the caller (the CSS variables)');
});

test('no motion: the same value, a value that is not a number, reduced motion, a hidden tab', () => {
  assert.equal(countPlan(1234, 1234), null);
  assert.equal(countPlan(null, 0), null, 'a first 0 has nowhere to count from');
  for (const value of [null, undefined, '—', '1234', NaN, Infinity, {}]) assert.equal(countPlan(10, value), null, String(value));
  assert.equal(countPlan(null, 1234, {reduced: true}), null);
  assert.equal(countPlan(1200, 1234, {reduced: true}), null);
  assert.equal(countPlan(null, 1234, {hidden: true}), null);
});

test('the passing values are whole numbers that only move towards the value, and the last one is the value', () => {
  for (const plan of [countPlan(null, 1234), countPlan(1300, 1234), countPlan(null, 3), countPlan(998, 1001)]) {
    assert.equal(countAt(plan, 0), plan.from);
    assert.equal(countAt(plan, plan.ms), plan.to);
    assert.equal(countAt(plan, plan.ms + 1000), plan.to);
    assert.equal(countAt(plan, -5), plan.from);
    const up = plan.to > plan.from;
    let last = plan.from;
    for (let t = 0; t <= plan.ms; t += 5) {
      const n = countAt(plan, t);
      assert.ok(Number.isInteger(n));
      assert.ok(up ? n >= last && n <= plan.to : n <= last && n >= plan.to, `t=${t}: ${n}`);
      last = n;
    }
  }
});

test('CountUp: the text is the final value in the screen\'s own format; nothing of the count is in the markup', () => {
  for (const value of [0, 7, 1234, 1234567]) {
    assert.equal(html({as: 'strong', value, format: num}), `<strong class="countup">${num(value)}</strong>`);
  }
  assert.equal(html({as: 'b', className: 'mono', style: {color: '#22D3EE'}, value: 12, format: num}), '<b class="countup mono" style="color:#22D3EE">12</b>');
  assert.equal(html({as: 'b', className: 'mono', style: {color: undefined}, value: 0, format: num}), '<b class="countup mono">0</b>');
  const out = html({as: 'strong', value: 1234, format: num});
  assert.ok(!/data-shown|data-counting|aria-/.test(out));
});

test('CountUp: a value that is not a number is shown as it is', () => {
  assert.equal(html({as: 'strong', value: null, format: num}), '<strong class="countup">—</strong>');
  assert.equal(html({as: 'strong', value: undefined, format: num}), '<strong class="countup">—</strong>');
  assert.equal(html({value: NaN, fallback: '기록 없음'}), '<span class="countup">기록 없음</span>');
});

// ── the count itself: lib/motion runCount with a stand-in element and clock ───────────────────────────────────────
function stage() {
  const attrs = {}, listeners = {}, frames = [];
  const log = {writes: [], painted: [], released: 0, cancelled: []};
  const el = {
    textContent: '1,234',  // what React rendered: the final value. A setter would fail the test: the count never writes text.
    setAttribute: (name, value) => { attrs[name] = value; log.writes.push([name, value]); },
    removeAttribute: name => { delete attrs[name]; },
  };
  Object.defineProperty(el, 'textContent', {get: () => '1,234', set: () => { throw new Error('the count wrote text'); }});
  const doc = {hidden: false, addEventListener: (type, fn) => { listeners[type] = fn; }, removeEventListener: type => { delete listeners[type]; }};
  let clock = 0;
  const env = {now: () => clock, raf: fn => frames.push(fn), caf: id => log.cancelled.push(id), doc, busy: () => () => { log.released += 1; }};
  const tick = ms => { clock += ms; const fn = frames.pop(); frames.length = 0; fn?.(); };
  return {el, attrs, doc, listeners, env, log, tick, pending: () => frames.length};
}

test('while it counts only data-shown changes; at the end both marks are gone and the text was never written', () => {
  const s = stage(), plan = countPlan(null, 1234);
  runCount(s.el, plan, num, {painted: n => s.log.painted.push(n), env: s.env});
  assert.deepEqual(s.attrs, {'data-counting': '', 'data-shown': '0'}, 'the first frame shows where it starts, not the final value');
  s.tick(100);
  assert.equal(s.attrs['data-counting'], '');
  const mid = Number(s.attrs['data-shown'].replaceAll(',', ''));
  assert.ok(mid > 0 && mid < 1234);
  assert.equal(s.attrs['data-shown'], num(mid), 'the passing value uses the same format');
  s.tick(200);
  s.tick(300);                                           // 600 ms: time is up
  assert.deepEqual(s.attrs, {});
  assert.equal(s.log.painted.at(-1), 1234);
  assert.equal(s.log.released, 1);
  assert.equal(s.pending(), 0, 'no frame is left running');
  assert.equal(s.listeners.visibilitychange, undefined);
  assert.equal(s.el.textContent, '1,234');
  assert.ok(s.log.writes.every(([name]) => name === 'data-counting' || name === 'data-shown'));
});

test('a newer value stops the count where it stands; a tab that gets hidden ends it on the final value', () => {
  const a = stage();
  const stop = runCount(a.el, countPlan(null, 1234), num, {painted: n => a.log.painted.push(n), env: a.env});
  a.tick(100);
  const stood = a.log.painted.at(-1);
  stop();
  assert.deepEqual(a.attrs, {});
  assert.equal(a.log.painted.at(-1), stood, 'the next count starts from the number that was on screen');
  assert.equal(a.log.released, 1);
  stop();
  assert.equal(a.log.released, 1, 'stopping twice is harmless');

  const b = stage();
  runCount(b.el, countPlan(1000, 1234), num, {painted: n => b.log.painted.push(n), env: b.env});
  b.tick(50);
  b.doc.hidden = true;
  b.listeners.visibilitychange();
  assert.deepEqual(b.attrs, {});
  assert.equal(b.log.painted.at(-1), 1234);
  assert.equal(b.log.released, 1);
});

// ── a screen that is still coming in: the count waits for the number's row (2026-12-01) ─────────────────────────────
test('held start: the start value is on screen at once, the plan\'s time begins after the hold and is not shortened', () => {
  const s = stage(), plan = countPlan(null, 1234);
  runCount(s.el, plan, num, {painted: n => s.log.painted.push(n), hold: 320, env: s.env});
  assert.deepEqual(s.attrs, {'data-counting': '', 'data-shown': '0'});
  s.tick(160);
  s.tick(160);                                           // 320 ms: the row is in, the count's own clock is at 0
  assert.deepEqual(s.attrs, {'data-counting': '', 'data-shown': '0'}, 'nothing has been counted while the row came in');
  assert.ok(s.log.painted.every(n => n === 0));
  s.tick(100);                                           // 100 ms into the plan: where a count without a hold is at 100 ms
  assert.equal(s.attrs['data-shown'], num(countAt(plan, 100)));
  s.tick(499);                                           // 599 ms into the plan: still counting
  assert.equal(s.attrs['data-counting'], '');
  s.tick(1);                                             // 600 ms: the plan's full time, after the hold
  assert.deepEqual(s.attrs, {});
  assert.equal(s.log.painted.at(-1), 1234);
  const t = stage();
  runCount(t.el, plan, num, {hold: 320, env: t.env});
  t.doc.hidden = true;
  t.listeners.visibilitychange();                        // a tab hidden during the hold ends on the final value too
  assert.deepEqual(t.attrs, {});
});

test('entranceLeft: what is left of the entrance around a number — its box and the part it sits in; 0 when no entrance runs or the browser cannot tell', () => {
  const animation = (name, endTime, currentTime) => ({animationName: name, currentTime, effect: {getComputedTiming: () => ({endTime})}});
  const tree = ({box = [], part = [], own = [], entering = true} = {}) => {
    const main = {parentElement: null};
    const row = {parentElement: main, getAnimations: () => []};
    const card = {parentElement: row, getAnimations: () => box};
    const body = {parentElement: card, getAnimations: () => part};
    return {parentElement: body, getAnimations: () => own, closest: sel => (entering && sel === 'main[data-route-motion="enter"]' ? main : null)};
  };
  assert.equal(entranceLeft(tree({box: [animation('box-in', 430, 100)]})), 330, 'delay and duration, less the time already run');
  assert.equal(entranceLeft(tree({box: [animation('box-in', 430, null)]})), 430, 'not started yet: all of it');
  assert.equal(entranceLeft(tree({box: [animation('box-in', 430, 400)], part: [animation('content-in', 640, 400)]})), 240, 'the part inside the box ends later: the number waits for it');
  assert.equal(entranceLeft(tree({box: [animation('other', 900, 0), animation('box-in', 200, 50)]})), 150, 'only the entrance counts');
  assert.equal(entranceLeft(tree()), 0, 'everything around it is in');
  assert.equal(entranceLeft(tree({box: [animation('box-in', 430, 100)], entering: false})), 0, 'no entrance on this screen (a period change, a 60 s refresh)');
  assert.equal(entranceLeft(null), 0);
  for (const name of ['box-in', 'content-in', 'row-in']) assert.ok(REVEAL_NAMES.includes(name), name);
  // the longest wait there can be is the screen's whole entrance
  assert.ok(enterDuration(MOTION, true) <= 1000);
  const source = read('../src/components/CountUp.jsx');
  assert.match(source, /hold: entranceLeft\(node\.current\)/, 'CountUp asks what is around it');
  assert.deepEqual([MOTION.countFirst, MOTION.countUpdate, MOTION.easeOut], [600, 300, [0.2, 0.8, 0.2, 1]], 'the times and the curve are as decided');
});

test('Dashboard: the five KPI numbers and the seven ticket numbers count; the average time and every other screen do not', () => {
  const page = read('../src/pages/OverviewPage.jsx');
  const uses = page.match(/<CountUp [^>]*\/>/g);
  assert.equal(uses.length, 4, 'one in the KPI loop (5 cards), one in the stage loop (5), 이관 회신 대기, Critical·High');
  for (const use of uses) assert.match(use, /format=\{num\}/);
  assert.match(page, /<CountUp as="strong" value=\{state\.error \|\| !cards \? null : Number\(cards\[key\]\.value \|\| 0\)\} format=\{num\} \/>/);
  assert.match(page, /<b className="mono">\{s\.avg_close_seconds == null \? '기록 없음' : socDuration\(s\.avg_close_seconds\)\}<\/b>/);
  const others = [...readdirSync(new URL('../src/pages/', import.meta.url)).map(f => `../src/pages/${f}`), ...readdirSync(new URL('../src/components/', import.meta.url)).map(f => `../src/components/${f}`)]
    .filter(f => f.endsWith('.jsx') && !f.endsWith('/OverviewPage.jsx') && !f.endsWith('/CountUp.jsx'));
  for (const file of others) assert.ok(!read(file).includes('CountUp'), file);
});

test('motion.css: a resting number has no rule; while counting the text keeps its place and the passing value is not read out', () => {
  assert.ok(!/(^|[\s,}])\.countup(\s*[{,]|::)/.test(rules), 'nothing styles .countup at rest');
  assert.match(rules, /\.countup\[data-counting\] \{ display: inline-block; position: relative; -webkit-text-fill-color: transparent; \}/);
  const after = /\.countup\[data-counting\]::after \{([^}]*)\}/.exec(rules)[1];
  assert.match(after, /content: attr\(data-shown\); content: attr\(data-shown\) \/ "";/, 'plain content first for browsers without alt text');
  assert.match(after, /position: absolute; top: 0; left: 0;/);
  assert.match(after, /-webkit-text-fill-color: currentColor;/);
  const reduced = /@media \(prefers-reduced-motion: reduce\) \{([\s\S]*)\}\s*$/.exec(rules)[1];
  assert.match(reduced, /\.countup\[data-counting\]::after \{ content: none; \}/);
  assert.ok(!read('../src/style.css').includes('countup'), 'style.css is not touched');
  // the big numbers already have fixed-width digits
  assert.match(read('../src/style.css'), /\.kpi strong \{[^}]*font-variant-numeric: tabular-nums/);
  assert.match(read('../src/style.css'), /\.mono \{[^}]*font-variant-numeric: tabular-nums/);
});
