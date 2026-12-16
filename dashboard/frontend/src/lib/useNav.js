import {useCallback, useEffect, useRef, useState} from 'react';
import {NAV_CLOSED, NAV_HOVER_CLOSE_MS, NAV_HOVER_OPEN_MS, NAV_PIN_MIN, navStep} from './menu';

// The sidebar's two states (UI stage 2). The rules are lib/menu navStep and navMode; these hooks only wire them to the
// browser. The pin is kept in the browser's storage; where storage is blocked it works until the page is reloaded.

const PIN_KEY = 'fe.nav.pinned';

function readPin() {
  try {
    return typeof window !== 'undefined' && window.localStorage.getItem(PIN_KEY) === '1';
  } catch {
    return false;
  }
}

function writePin(on) {
  try {
    if (on) window.localStorage.setItem(PIN_KEY, '1');
    else window.localStorage.removeItem(PIN_KEY);
  } catch {
    // storage is blocked: the pin lasts until the page is reloaded
  }
}

const pinQuery = () => (typeof window !== 'undefined' && window.matchMedia ? window.matchMedia(`(min-width: ${NAV_PIN_MIN}px)`) : null);

/** Whether the sidebar is pinned, and whether the window is wide enough for a pin to apply (the layout reads both). */
export function useNavPin() {
  const [pinned, setPinned] = useState(readPin);
  const [canPin, setCanPin] = useState(() => Boolean(pinQuery()?.matches));
  useEffect(() => {
    const query = pinQuery();
    if (!query) return undefined;
    const update = () => setCanPin(query.matches);
    update();
    query.addEventListener('change', update);
    return () => query.removeEventListener('change', update);
  }, []);
  const toggle = () => {
    writePin(!pinned);
    setPinned(!pinned);
  };
  return {pinned, canPin, toggle};
}

/**
 * The temporary opening of the sidebar. The pointer opens it after resting on it for a moment and closes it a moment
 * after leaving; keyboard focus opens it at once; the logo toggles it; Esc and a press outside close it.
 * Returns the state, the ref and handlers for the sidebar element, and the logo's toggle.
 */
export function useNavOpen(pathname) {
  const [state, setState] = useState(NAV_CLOSED);
  const root = useRef(null), timer = useRef(0);
  const send = useCallback(event => setState(s => navStep(s, event)), []);
  const later = (event, ms) => {
    clearTimeout(timer.current);
    timer.current = setTimeout(() => send(event), ms);
  };
  useEffect(() => () => clearTimeout(timer.current), []);
  useEffect(() => { send('navigate'); }, [pathname, send]);
  useEffect(() => {
    if (!state.open) return undefined;
    const onKey = e => {
      if (e.key === 'Escape') send('escape');
    };
    const onDown = e => {
      if (root.current && !root.current.contains(e.target)) send('outside');
    };
    window.addEventListener('keydown', onKey);
    document.addEventListener('pointerdown', onDown);
    return () => {
      window.removeEventListener('keydown', onKey);
      document.removeEventListener('pointerdown', onDown);
    };
  }, [state.open, send]);
  const handlers = {
    onPointerEnter: e => { if (e.pointerType !== 'touch') later('hover-in', NAV_HOVER_OPEN_MS); },
    onPointerLeave: e => { if (e.pointerType !== 'touch') later('hover-out', NAV_HOVER_CLOSE_MS); },
    // only focus that the keyboard brought: a mouse click on an item must not leave the sidebar open
    onFocus: e => { if (e.target.matches?.(':focus-visible')) send('focus-in'); },
    onBlur: e => { if (!e.currentTarget.contains(e.relatedTarget)) send('focus-out'); },
  };
  const toggle = () => {
    clearTimeout(timer.current);
    send('toggle');
  };
  return {open: state.open, root, handlers, toggle};
}
