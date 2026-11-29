// Console motion (2026-11-30). Durations and curves live in styles/motion.css; MOTION holds the same values for places
// with no stylesheet to read (tests, server rendering), and tests/motionMenu.test.mjs keeps the two in step.
// Pure functions first, the few browser helpers at the end. Only transform and opacity ever move.

export const MOTION = {
  easeOut: [0.2, 0.8, 0.2, 1],
  menuLead: 350,
  menuTrail: 550,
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

/** MOTION key → [CSS variable, parser]. */
export const MOTION_VARS = {
  easeOut: ['--motion-ease-out', parseBezier],
  menuLead: ['--motion-menu-lead', parseMs],
  menuTrail: ['--motion-menu-trail', parseMs],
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

// ── 1) Top menu selection mark ────────────────────────────────────────────────────────────────────────────────────
// One mark for the whole menu. It is a 1px-wide bar, so translate() is its left edge and scaleX() its width in pixels.

/** Where the mark sits inside the menu: along the bottom edge of the chosen item, in whole pixels (y is that bottom edge). */
export function indicatorBox(nav, link) {
  const left = Math.round(link.left - nav.left), right = Math.round(link.right - nav.left);
  return {x: left, w: Math.max(1, right - left), y: Math.round(link.bottom - nav.top)};
}

const px = n => Number(n.toFixed(2));
export const indicatorTransform = box => `translate(${px(box.x)}px, ${px(box.y)}px) scaleX(${px(box.w)})`;

const sameBox = (a, b) => (!a && !b) || Boolean(a && b && a.x === b.x && a.y === b.y && a.w === b.w);

/**
 * The slide from one item to another as sampled keyframes of one transform. The edge facing the target takes `lead` ms
 * and the other edge `trail` ms on the same curve, so the mark stretches and then settles.
 * Null means "do not slide": nothing to slide from, the same place, or an item on another row of a wrapped menu.
 */
export function indicatorKeyframes(from, to, {lead = MOTION.menuLead, trail = MOTION.menuTrail, ease = MOTION.easeOut, samples = 22} = {}) {
  if (!from || !to || sameBox(from, to) || Math.abs(from.y - to.y) > 1) return null;
  const curve = bezier(ease), duration = Math.max(lead, trail);
  const forward = to.x + to.w / 2 >= from.x + from.w / 2;
  const edge = (start, end, ms, t) => start + (end - start) * curve(Math.min(1, t / ms));
  const frames = [];
  for (let i = 0; i <= samples; i += 1) {
    const t = (duration * i) / samples;
    const left = edge(from.x, to.x, forward ? trail : lead, t);
    const right = edge(from.x + from.w, to.x + to.w, forward ? lead : trail, t);
    frames.push({offset: i / samples, transform: indicatorTransform({x: left, w: Math.max(1, right - left), y: to.y})});
  }
  return {frames, duration};
}

/**
 * What the mark does after a render or a resize.
 * 'keep': nothing changed. 'hide': the address has no menu item. 'place': straight there (first paint, resize, a new
 * badge width, another number of items, another row, reduced motion, hidden tab). 'slide': the chosen item changed.
 * prevKey is undefined before the first placement, so a reload or a direct address never slides.
 */
export function indicatorStep({prevKey, key, prevBox, box, reduced = false, hidden = false}) {
  const moved = prevKey !== undefined && prevKey !== key;
  if (!moved && sameBox(prevBox, box)) return 'keep';
  if (!box) return 'hide';
  if (!moved || reduced || hidden || !indicatorKeyframes(prevBox, box)) return 'place';
  return 'slide';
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
