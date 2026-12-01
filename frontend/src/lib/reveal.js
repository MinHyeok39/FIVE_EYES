// Staged entrance of a screen (2026-12-01): the browser side. When the console's <main> starts its entrance
// (lib/useRouteMotion) the boxes of the screen are numbered left to right, top to bottom, and styles/motion.css brings
// them in one after another by that number. The times and the order rule are in lib/motion.js.
import {REVEAL_CAP, cssMotion, revealOrder, revealStep} from './motion';

const BOXES = '.panel, .kpi';

/**
 * The units of a screen: every box (panel or KPI card) that is not inside another box, and any other direct child of
 * <main> that holds no box (a row of tabs, a notice, a bare table). The title band and the footer are not units.
 */
export function revealUnits(main) {
  const units = [];
  for (const child of main.children) {
    if (child.matches('.console-head, footer')) continue;
    const boxes = child.matches(BOXES) ? [child] : [...child.querySelectorAll(BOXES)].filter(box => !box.parentElement.closest(BOXES));
    units.push(...(boxes.length ? boxes : [child]));
  }
  return units;
}

/** Numbers the units that have no number yet. Boxes that arrive later (a screen's code still loading) form their own run. */
export function markReveal(main, motion = cssMotion()) {
  const fresh = revealUnits(main).filter(unit => !unit.hasAttribute('data-reveal'));
  if (!fresh.length) return 0;
  const order = revealOrder(fresh.map(unit => unit.getBoundingClientRect()));
  const step = revealStep(fresh.length, motion);
  order.forEach((unitIndex, place) => {
    const unit = fresh[unitIndex];
    unit.setAttribute('data-reveal', '');
    unit.style.setProperty('--reveal-i', String(Math.min(place, REVEAL_CAP)));
    unit.style.setProperty('--reveal-step', step + 'ms');
  });
  return fresh.length;
}

/** Numbers the boxes now and as they are added, until the returned function is called; that also takes the numbers off. */
export function watchReveal(main) {
  markReveal(main);
  const observer = typeof MutationObserver === 'function' ? new MutationObserver(() => markReveal(main)) : null;
  observer?.observe(main, {childList: true, subtree: true});
  return () => {
    observer?.disconnect();
    for (const unit of main.querySelectorAll('[data-reveal]')) {
      unit.removeAttribute('data-reveal');
      unit.style.removeProperty('--reveal-i');
      unit.style.removeProperty('--reveal-step');
    }
  };
}
