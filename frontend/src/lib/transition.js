import {cssMotion, markBusy, reducedMotion, tabHidden} from './motion';

// Intro → console entry (plan 2026-11-30, section 4-4). The move happens at once: the console mounts and starts loading.
// Above it a cover in the page color opens as a circle from the pressed button (components/TransitionOverlay, drawn by
// App outside the route outlet so that it stays through the intro → console swap; styles/motion.css draws it).
// One entry at a time, so the move never happens twice. With reduced motion or in a hidden tab the move is all there is.

const WATCHDOG_MS = 200;  // past the animation: the cover comes off even if `animationend` never arrives
const EDGE_PX = 4;        // the accent edge and its soft rim go fully past the far corner

/**
 * Where the cover opens from and how far: the middle of the pressed element (the same for a click and for Enter), and
 * the distance from there to the farthest corner of the window. Whole pixels.
 */
export function enterOrigin(rect, view) {
  const x = Math.round(rect.left + rect.width / 2), y = Math.round(rect.top + rect.height / 2);
  return {x, y, r: Math.ceil(Math.hypot(Math.max(x, view.width - x), Math.max(y, view.height - y))) + EDGE_PX};
}

export const originOf = el => enterOrigin(el.getBoundingClientRect(), {width: window.innerWidth, height: window.innerHeight});

/** 'ring' where a gradient radius can be animated (registered custom properties), 'fade' elsewhere: the cover just fades. */
export const enterShape = (css = globalThis.CSS) => (typeof css?.registerProperty === 'function' ? 'ring' : 'fade');

const IDLE = {active: false, origin: null};
const listeners = new Set();
let state = IDLE, release = null;

function emit() {
  for (const fn of listeners) fn();
}

export function subscribeTransition(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function transitionState() {
  return state;
}

const browser = () => ({
  reduced: reducedMotion,
  hidden: tabHidden,
  ms: () => cssMotion().enter,
  later: (fn, ms) => setTimeout(fn, ms),
  cancel: id => clearTimeout(id),
  busy: markBusy,
});

/**
 * Runs go() — the navigation — exactly once, right away, so the console mounts and loads under the cover.
 * 'cover': the cover is up and opens from `origin` ({x, y, r} of enterOrigin). 'now': no effect, only the move (no
 * origin, reduced motion, hidden tab). 'busy': an entry is already running; nothing happens, so the move is not repeated.
 */
export function beginTransition(origin, go, env = browser()) {
  if (state.active) return 'busy';
  if (!origin || env.reduced() || env.hidden()) {
    go();
    return 'now';
  }
  const done = env.busy(), timer = env.later(endTransition, env.ms() + WATCHDOG_MS);
  release = () => {
    env.cancel(timer);
    done();
  };
  state = {active: true, origin};
  emit();
  try {
    go();
  } catch (e) {
    endTransition();  // a move that failed must not leave the cover up
    throw e;
  }
  return 'cover';
}

/** Takes the cover off now: the animation is over, the watchdog fired, or the viewer pressed Esc, clicked or left the tab. Safe to call again. */
export function endTransition() {
  if (!state.active) return;
  const done = release;
  release = null;
  state = IDLE;
  done?.();
  emit();
}
