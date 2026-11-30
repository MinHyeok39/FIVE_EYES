import {useLayoutEffect, useRef} from 'react';
import {cssMotion, indicatorBox, indicatorKeyframes, indicatorStep, indicatorTransform, markBusy, reducedMotion, tabHidden} from './motion';

/** Where the mark is drawn right now, read back from its transform (mid-slide it is between two items). `base` is the nav's height now. */
function drawnBox(bar, base) {
  try {
    const m = new DOMMatrixReadOnly(getComputedStyle(bar).transform);
    return {x: m.e, y: m.f, h: m.d * base, base};
  } catch {
    return null;
  }
}

/** The nav's box as the mark's own frame: its content scrolls in a low window, and the mark scrolls with it. */
function frameOf(nav) {
  const box = nav.getBoundingClientRect();
  return {left: box.left, top: box.top - nav.scrollTop, height: nav.clientHeight};
}

/**
 * The sidebar's selection mark: one bar at the menu's left edge that slides from the previous item to the new one.
 * It is placed before the first paint, so a reload or a direct address shows it in place with no motion. A resize or a
 * different number of items puts it straight where it belongs (lib/motion indicatorStep).
 * Until it has been measured the nav carries no data-indicator and the items keep their own edge (styles/shell.css).
 * `key` is the chosen item's path (null when the address has none), `count` the number of items.
 */
export function useMenuIndicator(key, count) {
  const nav = useRef(null), bar = useRef(null);
  const last = useRef({key: undefined, box: null, slide: null});

  function stop() {
    const slide = last.current.slide;
    if (!slide) return;
    last.current.slide = null;
    slide.animation.cancel();
    slide.done();
  }

  function sync() {
    const n = nav.current, b = bar.current, was = last.current;
    if (!n || !b) return;
    const link = n.querySelector('a[aria-current="page"]');
    const navBox = frameOf(n);
    const box = link ? indicatorBox(navBox, link.getBoundingClientRect()) : null;
    const step = indicatorStep({prevKey: was.key, key, prevBox: was.box, box, reduced: reducedMotion(), hidden: tabHidden()});
    was.key = key;
    if (step === 'keep') return;
    const from = (was.slide && drawnBox(b, navBox.height)) || was.box;
    stop();
    was.box = box;
    if (step === 'hide') {
      delete n.dataset.indicator;
      return;
    }
    b.style.transform = indicatorTransform(box);
    n.dataset.indicator = 'idle';
    if (step !== 'slide' || typeof b.animate !== 'function') return;
    const motion = cssMotion();
    const keyframes = indicatorKeyframes(from, box, {lead: motion.menuLead, trail: motion.menuTrail, ease: motion.easeOut});
    if (!keyframes) return;
    const slide = {animation: b.animate(keyframes.frames, {duration: keyframes.duration, easing: 'linear'}), done: markBusy()};
    was.slide = slide;
    n.dataset.indicator = 'moving';
    const end = () => {
      if (last.current.slide !== slide) return;
      last.current.slide = null;
      slide.done();
      if (nav.current) nav.current.dataset.indicator = 'idle';
    };
    slide.animation.onfinish = end;
    slide.animation.oncancel = end;
  }

  const latest = useRef(sync);
  latest.current = sync;

  // After every render of the bar: the address or the number of items may have changed.
  useLayoutEffect(() => { sync(); });

  // Between renders: the window or the fonts may move the items.
  useLayoutEffect(() => {
    const n = nav.current;
    if (!n) return undefined;
    const again = () => latest.current();
    const observer = typeof ResizeObserver === 'function' ? new ResizeObserver(again) : null;
    if (observer) {
      observer.observe(n);
      n.querySelectorAll('a').forEach(a => observer.observe(a));
    }
    window.addEventListener('resize', again);
    document.fonts?.ready?.then(again, () => {});
    return () => {
      observer?.disconnect();
      window.removeEventListener('resize', again);
      stop();
    };
  }, [count]);

  return {nav, bar};
}
