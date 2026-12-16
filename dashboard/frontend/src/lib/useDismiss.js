import {useEffect} from 'react';

/**
 * The two listeners of a menu that closes on a press outside its box or on Esc. `box` holds the button and the menu together,
 * so a press on the button itself is the button's own toggle. Before it closes, a field inside that still has the focus is
 * let go first (`active()` is the focused element), so a value typed and not yet committed (components/FilterBar commits on
 * blur) is kept, not lost with the menu.
 */
export function dismissHandlers(box, close, active) {
  const leave = () => {
    const focused = active();
    if (focused && box.current?.contains(focused) && typeof focused.blur === 'function') focused.blur();
    close();
  };
  return {
    outside: e => { if (!box.current?.contains(e.target)) leave(); },
    escape: e => { if (e.key === 'Escape') leave(); },
  };
}

/** (2026-12-04) The filter menu, the period form and the account menu; the bell does the same in components/AlertCenter. */
export function useDismiss(open, close, box) {
  useEffect(() => {
    if (!open) return undefined;
    const {outside, escape} = dismissHandlers(box, close, () => document.activeElement);
    document.addEventListener('mousedown', outside);
    document.addEventListener('keydown', escape);
    return () => { document.removeEventListener('mousedown', outside); document.removeEventListener('keydown', escape); };
  }, [open, close, box]);
}
