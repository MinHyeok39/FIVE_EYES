// Moving the page to one of its own boxes (2026-12-03: the MDR list's 상세 and the detail's 목록으로).
// The console's top bar, and the title row where it sticks (wide windows), lie over the top of the page: a box brought
// "to the top" must stop below them. The arithmetic is apart from the DOM calls so a test can check it.

/** The bars that can stick to the top of the window, top to bottom. */
export const STICKY_BARS = ['.topbar', '.console-head'];
/** Room left between the bars and the box. */
export const SCROLL_GAP = 12;

/** Height of the window's top that the sticking bars cover right now (a bar that does not stick here counts 0). */
export function stickyHeight(doc, view) {
  return STICKY_BARS.reduce((sum, selector) => {
    const bar = doc.querySelector(selector);
    return bar && view.getComputedStyle(bar).position === 'sticky' ? sum + bar.getBoundingClientRect().height : sum;
  }, 0);
}

/** Where the page must be scrolled to so a box whose top is `boxTop` px from the window's top comes right under the bars. */
export const scrollTarget = (scrollY, boxTop, covered, gap = SCROLL_GAP) => Math.max(0, Math.round(scrollY + boxTop - covered - gap));

/** Scrolls the page so the box shows under the bars: at once for a reader who asked for less motion, gliding otherwise. */
export function scrollToBox(box) {
  const doc = box?.ownerDocument, view = doc?.defaultView;
  if (!view?.scrollTo) return;
  const still = Boolean(view.matchMedia?.('(prefers-reduced-motion: reduce)').matches);
  view.scrollTo({top: scrollTarget(view.scrollY, box.getBoundingClientRect().top, stickyHeight(doc, view)), behavior: still ? 'auto' : 'smooth'});
}
