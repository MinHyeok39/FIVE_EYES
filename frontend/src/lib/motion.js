// Console motion (2026-11-30). Durations and curves live in styles/motion.css; MOTION holds the same values for places
// with no stylesheet to read (tests, server rendering), and tests/motionMenu.test.mjs keeps the two in step.
// Pure functions first, the few browser helpers at the end. Only transform and opacity ever move, but for the page's
// left edge beside the sidebar (navPush).

export const MOTION = {
  easeOut: [0.2, 0.8, 0.2, 1],
  easeIn: [0.4, 0, 1, 1],
  easeInOut: [0.4, 0, 0.2, 1],
  menuLead: 350,
  menuTrail: 550,
  navOpen: 160,
  navPush: 180,
  routeLeave: 1,   // 0 turns the leaving fade off: screens then change at once and only the entrance plays
  routeExit: 90,
  titleLetter: 180,
  titleSpread: 120,
  headItem: 160,
  boxStart: 50,
  boxItem: 280,
  boxStep: 50,
  boxShift: 8,
  contentLead: 110,
  contentItem: 200,
  contentStep: 30,
  countFirst: 600,
  countUpdate: 300,
};

/** '350ms' or '.35s' as milliseconds; null when it is neither. */
export function parseMs(text) {
  const m = /^\s*(\d*\.?\d+)(ms|s)\s*$/.exec(text || '');
  return m ? Number(m[1]) * (m[2] === 's' ? 1000 : 1) : null;
}

/** 'cubic-bezier(.2, .8, .2, 1)' as its four numbers; null when it is not one. */
export function parseBezier(text) {
  const m = /^\s*cubic-bezier\(([^)]+)\)\s*$/.exec(text || '');
  const points = m ? m[1].split(',').map(Number) : [];
  return points.length === 4 && points.every(Number.isFinite) ? points : null;
}

const parseNumber = text => (/^\s*-?\d*\.?\d+\s*$/.test(text || '') ? Number(text) : null);
const parsePx = text => { const m = /^\s*(\d*\.?\d+)px\s*$/.exec(text || ''); return m ? Number(m[1]) : null; };

/** MOTION key → [CSS variable, parser]. */
export const MOTION_VARS = {
  easeOut: ['--motion-ease-out', parseBezier],
  easeIn: ['--motion-ease-in', parseBezier],
  easeInOut: ['--motion-ease-in-out', parseBezier],
  menuLead: ['--motion-menu-lead', parseMs],
  menuTrail: ['--motion-menu-trail', parseMs],
  navOpen: ['--motion-nav-open', parseMs],
  navPush: ['--motion-nav-push', parseMs],
  routeLeave: ['--motion-route-leave', parseNumber],
  routeExit: ['--motion-route-exit', parseMs],
  titleLetter: ['--motion-title-letter', parseMs],
  titleSpread: ['--motion-title-spread', parseMs],
  headItem: ['--motion-head-item', parseMs],
  boxStart: ['--motion-box-start', parseMs],
  boxItem: ['--motion-box-item', parseMs],
  boxStep: ['--motion-box-step', parseMs],
  boxShift: ['--motion-box-shift', parsePx],
  contentLead: ['--motion-content-lead', parseMs],
  contentItem: ['--motion-content-item', parseMs],
  contentStep: ['--motion-content-step', parseMs],
  countFirst: ['--motion-count-first', parseMs],
  countUpdate: ['--motion-count-update', parseMs],
};

/** CSS cubic-bezier(x1, y1, x2, y2) as a function of progress 0..1. */
export function bezier([x1, y1, x2, y2]) {
  const at = (a, b, t) => 3 * a * t * (1 - t) ** 2 + 3 * b * t * t * (1 - t) + t ** 3;
  return x => {
    if (x <= 0) return 0;
    if (x >= 1) return 1;
    let low = 0, high = 1;
    for (let i = 0; i < 30; i += 1) {  // x(t) only rises while 0 <= x1, x2 <= 1, so halving finds t
      const mid = (low + high) / 2;
      if (at(x1, x2, mid) < x) low = mid; else high = mid;
    }
    return at(y1, y2, (low + high) / 2);
  };
}

// ── 1) Sidebar selection mark ─────────────────────────────────────────────────────────────────────────────────────
// One mark for the whole menu, a bar at the menu's left edge. Its box is as tall as the nav (styles/motion.css: top 0,
// height 100%), so translate() is its upper end and scaleY() the share of the nav's height it covers. The base has to
// be large: with a 1px base Chrome at 75% zoom drew the bar 1/0.75 times too long (seen 2026-11-30 on the old
// horizontal menu), as if the 1px box became one whole device pixel and was scaled from there. With the nav as the
// base such a fitting is off by less than a pixel at any zoom.

/**
 * Where the mark sits inside the menu, in CSS pixels as measured (nothing is rounded): y and h are the chosen item's
 * whole box from its upper to its lower edge, x its left edge, base the nav's height that the scale is a share of.
 * Null while the nav has no height.
 */
export function indicatorBox(nav, link) {
  if (!(nav.height > 0)) return null;
  return {x: link.left - nav.left, y: link.top - nav.top, h: Math.max(0, link.bottom - link.top), base: nav.height};
}

/** The share of the base a length covers: the scaleY() of the mark. */
export const indicatorScale = (h, base) => h / base;

const px = n => Number(n.toFixed(3));
export const indicatorTransform = box => `translate(${px(box.x)}px, ${px(box.y)}px) scaleY(${Number(indicatorScale(box.h, box.base).toFixed(6))})`;

const near = (a, b) => Math.abs(a - b) < 0.001;
const sameBox = (a, b) => (!a && !b) || Boolean(a && b && near(a.x, b.x) && near(a.y, b.y) && near(a.h, b.h) && near(a.base, b.base));

/**
 * The slide from one item to another as sampled keyframes of one transform. The end facing the target takes `lead` ms
 * and the other end `trail` ms on the same curve, so the mark stretches and then settles.
 * Every frame is a share of the nav as it is now (to.base); `from` only gives the place to start from.
 * Null means "do not slide": nothing to slide from, the same place, or an item that is not in the same column.
 */
export function indicatorKeyframes(from, to, {lead = MOTION.menuLead, trail = MOTION.menuTrail, ease = MOTION.easeOut, samples = 22} = {}) {
  if (!from || !to || sameBox(from, to) || Math.abs(from.x - to.x) > 1) return null;
  const curve = bezier(ease), duration = Math.max(lead, trail);
  const down = to.y + to.h / 2 >= from.y + from.h / 2;
  const edge = (start, end, ms, t) => start + (end - start) * curve(Math.min(1, t / ms));
  const frames = [];
  for (let i = 0; i <= samples; i += 1) {
    const t = (duration * i) / samples;
    const upper = edge(from.y, to.y, down ? trail : lead, t);
    const lower = edge(from.y + from.h, to.y + to.h, down ? lead : trail, t);
    frames.push({offset: i / samples, transform: indicatorTransform({x: to.x, y: upper, h: Math.max(1, lower - upper), base: to.base})});
  }
  return {frames, duration};
}

/**
 * What the mark does after a render or a resize.
 * 'keep': nothing changed. 'hide': the address has no menu item. 'place': straight there (first paint, resize, another
 * number of items, another column, reduced motion, hidden tab). 'slide': the chosen item changed.
 * prevKey is undefined before the first placement, so a reload or a direct address never slides.
 */
export function indicatorStep({prevKey, key, prevBox, box, reduced = false, hidden = false}) {
  const moved = prevKey !== undefined && prevKey !== key;
  if (!moved && sameBox(prevBox, box)) return 'keep';
  if (!box) return 'hide';
  if (!moved || reduced || hidden || !indicatorKeyframes(prevBox, box)) return 'place';
  return 'slide';
}

// ── 2) Screen change ──────────────────────────────────────────────────────────────────────────────────────────────
// The key is the menu item an address belongs to (lib/menu menuKey), so a ticket and its list share one.

/** Rows that get their own delay; the rows after them share the last one (styles/motion.css :nth-child(n+7)). */
/** The keyframes of the staged entrance in styles/motion.css. */
export const REVEAL_NAMES = ['letter-in', 'head-in', 'box-in', 'content-in', 'row-in'];
/** Boxes come in at most this far apart in all, and never closer than this; so only so many get a place of their own. */
export const BOX_SPREAD = 360, BOX_STEP_MIN = 30, REVEAL_CAP = BOX_SPREAD / BOX_STEP_MIN;
/** Inside a box the first parts come in one by one; from this one on they share a delay (styles/motion.css). */
export const CONTENT_ROWS = 5;

/**
 * 'enter' when the screen's entrance plays, null when nothing moves. It plays when the console first mounts and when
 * the menu item changes — by a menu click, a link inside a screen, or the browser's back and forward alike.
 * A 60 s refresh, a filter or period change, a toast or a modal changes no key, so it never replays.
 */
export function routeMotion(prevKey, key, {first = false, reduced = false, hidden = false} = {}) {
  if (reduced || hidden) return null;
  return first || prevKey !== key ? 'enter' : null;
}

/**
 * How long the staged entrance takes at most: the last box starts BOX_SPREAD after the first, and the last part inside
 * it is in a little later. After a leaving fade everything starts once the fade is over. Under a second from the click.
 */
export const enterDuration = (motion = MOTION, lead = false) =>
  (lead ? motion.routeExit : 0) + motion.boxStart + BOX_SPREAD + motion.contentLead + CONTENT_ROWS * motion.contentStep + motion.contentItem;

/** The gap between two boxes for a screen of `count` boxes: the usual step, closer when there are many, never under the least. */
export function revealStep(count, motion = MOTION) {
  if (count <= 1) return 0;
  return Math.round(Math.min(motion.boxStep, Math.max(BOX_STEP_MIN, BOX_SPREAD / (count - 1))));
}

/**
 * The order boxes come in, left to right and then top to bottom: the indexes of `rects` ({top, left}) in that order.
 * Boxes whose tops are within `tolerance` px of the row's first box are one row.
 */
export function revealOrder(rects, tolerance = 24) {
  const byTop = rects.map((rect, index) => ({index, top: rect.top, left: rect.left})).sort((a, b) => a.top - b.top || a.left - b.left);
  const rows = [];
  for (const item of byTop) {
    const row = rows.at(-1);
    if (row && item.top - row[0].top <= tolerance) row.push(item); else rows.push([item]);
  }
  return rows.flatMap(row => row.sort((a, b) => a.left - b.left).map(item => item.index));
}

// ── 3) Count-up of the big numbers ────────────────────────────────────────────────────────────────────────────────

const isNumber = v => typeof v === 'number' && Number.isFinite(v);
const countCurve = bezier(MOTION.easeOut);

/**
 * How a big number gets to its value: {from, to, ms}, or null for "just show it".
 * `shown` is the number on screen now (null when none has been shown here yet). The first showing counts from 0 in
 * `first` ms; a new value counts from the shown one in `update` ms; the same value, a value that is not a number,
 * reduced motion and a hidden tab do not move.
 */
export function countPlan(shown, value, {reduced = false, hidden = false, first = MOTION.countFirst, update = MOTION.countUpdate} = {}) {
  if (!isNumber(value) || reduced || hidden) return null;
  const from = isNumber(shown) ? shown : 0;
  if (from === value) return null;
  return {from, to: value, ms: isNumber(shown) ? update : first};
}

/** The whole number to show `elapsed` ms into a plan; exactly the value once the time is up. */
export function countAt(plan, elapsed, curve = countCurve) {
  if (elapsed >= plan.ms) return plan.to;
  return Math.round(plan.from + (plan.to - plan.from) * curve(Math.max(0, elapsed) / plan.ms));
}

/**
 * How long, in ms, until an element inside a screen that is coming in is fully shown; 0 when no entrance runs on it.
 * The boxes of a screen and the parts inside them come in one after another (styles/motion.css, REVEAL_NAMES), and a
 * number whose data is already there would otherwise count while it is still unseen. What is left is read from the
 * running animations themselves (delay included), on the element and everything around it up to <main>.
 */
export function entranceLeft(el) {
  const main = el?.closest?.('main[data-route-motion="enter"]');
  if (!main) return 0;
  let left = 0;
  for (let node = el; node && node !== main; node = node.parentElement) {
    if (typeof node.getAnimations !== 'function') continue;
    for (const animation of node.getAnimations()) {
      if (!REVEAL_NAMES.includes(animation.animationName)) continue;
      const end = Number(animation.effect?.getComputedTiming?.().endTime), at = Number(animation.currentTime ?? 0);
      if (Number.isFinite(end) && Number.isFinite(at)) left = Math.max(left, end - at);
    }
  }
  return left;
}

// ── Browser helpers ───────────────────────────────────────────────────────────────────────────────────────────────

export const reducedMotion = () => typeof window !== 'undefined' && Boolean(window.matchMedia?.('(prefers-reduced-motion: reduce)').matches);
export const tabHidden = () => typeof document !== 'undefined' && document.hidden === true;

/** The values of styles/motion.css as numbers; MOTION where there is no stylesheet to read. */
export function cssMotion() {
  if (typeof document === 'undefined' || typeof getComputedStyle !== 'function') return MOTION;
  const css = getComputedStyle(document.documentElement);
  return Object.fromEntries(Object.entries(MOTION_VARS).map(([key, [name, parse]]) => [key, parse(css.getPropertyValue(name)) ?? MOTION[key]]));
}

let moving = 0;
/** For screen checks: <html data-motion="busy"> while anything moves, "idle" once the returned function has been called for all of it. */
export function markBusy() {
  if (typeof document === 'undefined') return () => {};
  let open = true;
  moving += 1;
  document.documentElement.dataset.motion = 'busy';
  return () => {
    if (!open) return;
    open = false;
    moving -= 1;
    if (moving === 0) document.documentElement.dataset.motion = 'idle';
  };
}

/**
 * Plays a count plan on an element without touching its text: the text stays the final value (what a screen reader and
 * a test read, and what holds the width) while data-shown carries the passing value that styles/motion.css draws over it.
 * `painted(n)` reports the number on screen. Returns "stop now": a newer value stops it where it stands; the end of the
 * plan or a tab that gets hidden ends it on the final value. data-counting is on the element only while it runs.
 * `hold` ms come first: the start value is on screen at once and stays until then, and only then the plan's time runs
 * (a row that is still coming in, entranceLeft). The plan's own time and curve are not changed by it.
 */
export function runCount(el, plan, format, {curve = countCurve, painted = () => {}, hold = 0, env = {}} = {}) {
  const now = env.now || (() => performance.now());
  const raf = env.raf || (fn => requestAnimationFrame(fn)), caf = env.caf || (id => cancelAnimationFrame(id));
  const doc = env.doc || document, release = (env.busy || markBusy)();
  const started = now() + Math.max(0, hold || 0);   // before it, elapsed is negative and countAt gives the start value
  let frame = 0, over = false;
  const stop = () => {
    if (over) return;
    over = true;
    caf(frame);
    doc.removeEventListener('visibilitychange', onHide);
    el.removeAttribute('data-counting');
    el.removeAttribute('data-shown');
    release();
  };
  const finish = () => {
    painted(plan.to);
    stop();
  };
  function onHide() {
    if (doc.hidden) finish();
  }
  const step = () => {
    const elapsed = now() - started;
    if (elapsed >= plan.ms) {
      finish();
      return;
    }
    const n = countAt(plan, elapsed, curve);
    el.setAttribute('data-shown', format(n));
    painted(n);
    frame = raf(step);
  };
  el.setAttribute('data-counting', '');
  el.setAttribute('data-shown', format(plan.from));
  doc.addEventListener('visibilitychange', onHide);
  frame = raf(step);
  return stop;
}
