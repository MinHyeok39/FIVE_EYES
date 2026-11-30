import {flushSync} from 'react-dom';
import {cssMotion, markBusy, reducedMotion, tabHidden} from './motion';

// The leaving fade of a menu move. The old screen is a snapshot that fades for --motion-route-exit while the new one is
// already mounted and loading (View Transitions API). Only <main> takes part: styles/motion.css names it, and lifts the
// sidebar with its selection mark, the top bar and the toasts out of the fade, only while <html data-route-leaving> is set.
// The move happens at once, with the entrance only, when --motion-route-leave is 0, when the browser has no
// startViewTransition, with reduced motion, in a hidden tab, or while a modal is open. The move itself always happens.

const WATCHDOG_MS = 500;

let lead = false;
/** True only inside a leaving fade's move: the layout's entrance then waits for the fade (lib/useRouteMotion). */
export function takeLead() {
  const was = lead;
  lead = false;
  return was;
}

const browser = () => ({
  doc: typeof document === 'undefined' ? null : document,
  on: () => cssMotion().routeLeave !== 0,
  reduced: reducedMotion,
  hidden: tabHidden,
  now: () => performance.now(),
  sync: flushSync,
  later: (fn, ms) => setTimeout(fn, ms),
  cancel: id => clearTimeout(id),
  busy: markBusy,
});

/**
 * Runs go() — the navigation — exactly once: inside a leaving fade when one can play ('fade'), right away otherwise ('now').
 * For screen checks <html data-route-leave-ms="a/b"> keeps the last fade's times in ms: click → move, click → fade over.
 */
export function leaveThen(go, env = browser()) {
  let went = false;
  const move = () => {
    if (went) return;
    went = true;
    go();
  };
  const {doc} = env;
  if (!doc || !env.on() || typeof doc.startViewTransition !== 'function' || env.reduced() || env.hidden() || doc.querySelector('.modal-backdrop')) {
    move();
    return 'now';
  }
  const root = doc.documentElement, started = env.now();
  let moved = started, over = false, done = () => {};
  const watchdog = env.later(move, WATCHDOG_MS);  // a transition that never calls back must not hold the move
  const end = () => {
    if (over) return;
    over = true;
    env.cancel(watchdog);
    delete root.dataset.routeLeaving;
    done();
  };
  try {
    root.dataset.routeLeaving = '';
    done = env.busy();
    const transition = doc.startViewTransition(() => {
      moved = env.now();
      lead = !went;
      try {
        env.sync(move);
      } finally {
        lead = false;
      }
    });
    const finish = () => {
      end();
      root.dataset.routeLeaveMs = `${Math.round(moved - started)}/${Math.round(env.now() - started)}`;
    };
    transition.finished.then(finish, finish);
    transition.ready?.catch(() => {});  // a skipped transition rejects `ready`; the move has still happened
    return 'fade';
  } catch {
    end();
    move();
    return 'now';
  }
}
